#!/usr/bin/env python3
"""Tiny distributed shard coordinator for bloodhound target searches.

Splits a template's mixed-radix candidate space into fixed-size units, hands
units out to workers over HTTP, tracks verified progress and work points, and
persists everything to a JSON state file so it can be restarted.

SAFETY / SCOPE: use only against wallets you own or are explicitly authorized
to test (e.g. your own test wallets or an authorized puzzle target). A worker
never receives any seed phrase; it only gets a [start, count) range. Any match
reported by a worker is re-verified locally against the target address before
it is accepted.

Usage:
  ./pool/coordinator.py --target <ADDRESS> --template '<template>' \
      --unit 268435456 --port 8787 --state ./pool/state.json [--chain solana]

Endpoints (JSON):
  GET  /work?worker=ID   claim one unit (204 when nothing left, {"solved":true}
                         once a match has been accepted)
  POST /heartbeat        {"worker":ID,"unit":N} renew the claim lease
  POST /result           {"worker":ID,"unit":N,"no_match":true,"scanned":N}
                         or {"worker":ID,"unit":N,"found":true,"phrase":"..."}
                         or {"worker":ID,"unit":N,"error":"..."} (requeues unit)
  GET  /status           job progress, per-worker points, solved phrase if any
"""

import argparse
import json
import os
import re
import subprocess
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse, parse_qs

HERE = os.path.dirname(os.path.abspath(__file__))
DEFAULT_BLOODHOUND = os.path.normpath(os.path.join(HERE, "..", "bloodhound"))


def atomic_save(path, obj):
    tmp = path + ".tmp.%d" % os.getpid()
    with open(tmp, "w") as f:
        json.dump(obj, f, indent=1, sort_keys=True)
    os.replace(tmp, path)


class Pool:
    def __init__(self, args):
        self.bloodhound = os.path.abspath(args.bloodhound)
        self.unit = int(args.unit)
        self.lease = float(args.lease)
        self.port = int(args.port)
        self.state_path = os.path.abspath(args.state)
        self.lock = threading.Lock()

        if not os.path.exists(self.bloodhound):
            sys.exit("bloodhound binary not found: %s" % self.bloodhound)

        # Candidate count comes from bloodhound itself so masks are exact.
        out = subprocess.check_output(
            [self.bloodhound, "scan", "--template", args.template, "--info"], text=True
        )
        total = int(out.strip())
        if total <= 0:
            sys.exit("empty template search space")

        self.total = total
        self.nunits = (total + self.unit - 1) // self.unit

        self.state = {
            "created": time.time(),
            "target": args.target,
            "template": args.template,
            "chain": args.chain or "",
            "solver_args": list(args.solver_arg or []),
            "unit": self.unit,
            "total": total,
            "nunits": self.nunits,
            "units": {},   # str(unit_id) -> {status, worker?, lease?, scanned?, attempts?}
            "workers": {}, # worker_id -> {points, units, found, last_seen}
            "solved": None,
        }

        if os.path.exists(self.state_path):
            try:
                loaded = json.load(open(self.state_path))
            except Exception as exc:
                sys.exit("could not read state file %s: %s" % (self.state_path, exc))
            same = (
                loaded.get("target") == self.state["target"]
                and loaded.get("template") == self.state["template"]
                and loaded.get("unit") == self.state["unit"]
                and loaded.get("total") == self.state["total"]
                and (loaded.get("chain") or "") == self.state["chain"]
            )
            if not same:
                sys.exit(
                    "state file %s is for a different target/template/unit; "
                    "use a new --state path" % self.state_path
                )
            self.state = loaded
            # Preserve CLI solver args on restart if the file had none.
            if not self.state.get("solver_args"):
                self.state["solver_args"] = list(args.solver_arg or [])
            print("resuming state: %s" % self.state_path)
        self.save()

        done = sum(1 for u in self.state["units"].values() if u.get("status") == "done")
        print(
            "job target=%s template=%r total=%d unit=%d units=%d done=%d solved=%s"
            % (
                self.state["target"],
                self.state["template"],
                self.total,
                self.unit,
                self.nunits,
                done,
                bool(self.state["solved"]),
            )
        )

    def save(self):
        atomic_save(self.state_path, self.state)

    def unit_range(self, uid):
        start = uid * self.unit
        end = min(start + self.unit, self.total)
        return start, end - start

    def worker_rec(self, wid):
        w = self.state["workers"].setdefault(
            wid, {"points": 0, "units": 0, "found": False, "last_seen": 0}
        )
        w["last_seen"] = time.time()
        return w

    def claim(self, wid):
        with self.lock:
            self.worker_rec(wid)
            if self.state["solved"]:
                self.save()
                return {"solved": True, "phrase": self.state["solved"].get("phrase")}
            now = time.time()
            pick = None
            for uid in range(self.nunits):
                key = str(uid)
                rec = self.state["units"].get(key)
                if rec is None or rec.get("status") in ("pending", "failed"):
                    pick = uid
                    break
                if rec.get("status") == "claimed" and rec.get("lease", 0) < now:
                    pick = uid
                    break
            if pick is None:
                self.save()
                return None
            start, count = self.unit_range(pick)
            rec = self.state["units"].setdefault(str(pick), {})
            rec.update({
                "status": "claimed",
                "worker": wid,
                "lease": now + self.lease,
                "attempts": rec.get("attempts", 0) + 1,
                "claimed_at": now,
            })
            self.save()
            return {
                "job_id": self.state["created"],
                "unit": pick,
                "start": start,
                "count": count,
                "target": self.state["target"],
                "template": self.state["template"],
                "chain": self.state["chain"],
                "solver_args": self.state.get("solver_args", []),
            }

    def heartbeat(self, wid, uid):
        with self.lock:
            rec = self.state["units"].get(str(uid))
            ok = bool(rec and rec.get("status") == "claimed" and rec.get("worker") == wid)
            if ok:
                rec["lease"] = time.time() + self.lease
                self.save()
            return ok

    def result(self, data):
        wid = str(data.get("worker", ""))[:128]
        if not wid:
            return 400, {"error": "missing worker"}
        try:
            uid = int(data.get("unit"))
        except (TypeError, ValueError):
            return 400, {"error": "missing/invalid unit"}
        if uid < 0 or uid >= self.nunits:
            return 400, {"error": "unit out of range"}

        with self.lock:
            self.worker_rec(wid)
            rec = self.state["units"].setdefault(str(uid), {})
            if rec.get("status") == "done":
                self.save()
                return 409, {"error": "unit already done"}
            if rec.get("status") == "claimed" and rec.get("worker") not in (None, wid):
                return 409, {"error": "unit claimed by another worker"}
            if self.state["solved"] and not data.get("found"):
                self.save()
                return 200, {"ok": True, "ignored": "already solved"}
            start, count = self.unit_range(uid)

        # Re-verify a claimed match against the target with bloodhound itself.
        if data.get("found"):
            phrase = str(data.get("phrase", "")).strip()
            if not phrase:
                return 400, {"error": "missing phrase"}
            ok, detail = self.verify_phrase(phrase)
            if not ok:
                with self.lock:
                    rec = self.state["units"].setdefault(str(uid), {})
                    rec["status"] = "pending"
                    rec.pop("worker", None)
                    rec["last_error"] = detail
                    self.save()
                return 422, {"ok": False, "verified": False, "error": detail}
            with self.lock:
                now = time.time()
                rec = self.state["units"].setdefault(str(uid), {})
                rec.update({"status": "done", "worker": wid, "scanned": count,
                            "finished_at": now, "found": True})
                w = self.worker_rec(wid)
                w["points"] += count
                w["units"] += 1
                w["found"] = True
                if not self.state["solved"]:
                    self.state["solved"] = {
                        "phrase": phrase,
                        "target": self.state["target"],
                        "worker": wid,
                        "unit": uid,
                        "counter": start,
                        "time": now,
                    }
                self.save()
            return 200, {"ok": True, "verified": True, "solved": True}

        if data.get("error"):
            with self.lock:
                rec = self.state["units"].setdefault(str(uid), {})
                rec["status"] = "pending"
                rec.pop("worker", None)
                rec["last_error"] = str(data["error"])[:300]
                self.save()
            return 200, {"ok": True, "requeued": True}

        if not data.get("no_match"):
            return 400, {"error": "result must be found, no_match or error"}
        try:
            scanned = int(data.get("scanned"))
        except (TypeError, ValueError):
            return 400, {"error": "missing/invalid scanned"}
        # A clean no-match report must account for the whole assigned unit.
        if scanned != count:
            with self.lock:
                rec = self.state["units"].setdefault(str(uid), {})
                rec["status"] = "pending"
                rec.pop("worker", None)
                rec["last_error"] = "partial scan: %d of %d" % (scanned, count)
                self.save()
            return 400, {"error": "partial scan; unit requeued"}

        with self.lock:
            now = time.time()
            rec = self.state["units"].setdefault(str(uid), {})
            rec.update({"status": "done", "worker": wid, "scanned": scanned,
                        "finished_at": now, "elapsed": data.get("elapsed"),
                        "rate": data.get("rate")})
            w = self.worker_rec(wid)
            w["points"] += scanned
            w["units"] += 1
            self.save()
        return 200, {"ok": True}

    def verify_phrase(self, phrase):
        cmd = [self.bloodhound, "target", "--target", self.state["target"],
               "--template", phrase, "--count", "1"]
        if self.state.get("chain"):
            cmd += ["--chain", self.state["chain"]]
        try:
            p = subprocess.run(cmd, capture_output=True, text=True, timeout=60)
        except Exception as exc:
            return False, "verification error: %s" % exc
        out = (p.stdout or "") + (p.stderr or "")
        if p.returncode == 0 and "*** MATCH ***" in out:
            return True, ""
        return False, "phrase does not match target"

    def status(self):
        with self.lock:
            units = self.state["units"]
            done = [u for u in units.values() if u.get("status") == "done"]
            claimed = [u for u in units.values() if u.get("status") == "claimed"]
            scanned = sum(int(u.get("scanned", 0)) for u in done)
            return {
                "target": self.state["target"],
                "template": self.state["template"],
                "total": self.total,
                "unit": self.unit,
                "nunits": self.nunits,
                "units_done": len(done),
                "units_claimed": len(claimed),
                "units_pending": self.nunits - len(done) - len(claimed),
                "candidates_done": scanned,
                "percent": round(100.0 * scanned / self.total, 4),
                "workers": self.state["workers"],
                "solved": self.state["solved"],
            }


def make_handler(pool):
    class Handler(BaseHTTPRequestHandler):
        server_version = "bloodhound-pool/0.1"

        def log_message(self, fmt, *args):
            pass  # keep stdout for claims/results/status only

        def send_json(self, code, obj):
            body = json.dumps(obj).encode()
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self):
            u = urlparse(self.path)
            if u.path == "/work":
                q = parse_qs(u.query)
                wid = (q.get("worker") or [""])[0][:128]
                if not wid:
                    return self.send_json(400, {"error": "missing worker"})
                work = pool.claim(wid)
                if work is None:
                    return self.send_json(204, {})
                if work.get("solved"):
                    print("[%s] worker=%s job already solved" % (time.strftime("%H:%M:%S"), wid))
                else:
                    print("[%s] claim worker=%s unit=%d start=%d count=%d" % (
                        time.strftime("%H:%M:%S"), wid, work["unit"], work["start"], work["count"]))
                return self.send_json(200, work)
            if u.path == "/status":
                st = pool.status()
                print("[%s] status %.2f%% (%d/%d units, %d workers)" % (
                    time.strftime("%H:%M:%S"), st["percent"], st["units_done"],
                    st["nunits"], len(st["workers"])))
                return self.send_json(200, st)
            return self.send_json(404, {"error": "not found"})

        def do_POST(self):
            u = urlparse(self.path)
            try:
                length = int(self.headers.get("Content-Length", "0"))
                data = json.loads(self.rfile.read(length).decode() or "{}")
            except Exception:
                return self.send_json(400, {"error": "invalid JSON"})
            if u.path == "/heartbeat":
                ok = pool.heartbeat(str(data.get("worker", "")), data.get("unit"))
                return self.send_json(200 if ok else 409, {"ok": ok})
            if u.path == "/result":
                code, resp = pool.result(data)
                print("[%s] result worker=%s unit=%s code=%d resp=%s" % (
                    time.strftime("%H:%M:%S"), data.get("worker"), data.get("unit"),
                    code, json.dumps(resp)))
                return self.send_json(code, resp)
            return self.send_json(404, {"error": "not found"})

    return Handler


def main():
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--target", required=True, help="address to match (you own/are authorized to test)")
    ap.add_argument("--template", required=True, help="12/24-word template with masks")
    ap.add_argument("--unit", type=int, default=1 << 28,
                    help="candidates per work unit (default 2^28)")
    ap.add_argument("--port", type=int, default=8787)
    ap.add_argument("--bind", default="127.0.0.1", help="listen address (default 127.0.0.1)")
    ap.add_argument("--state", default=os.path.join(HERE, "state.json"))
    ap.add_argument("--lease", type=float, default=7200.0,
                    help="seconds before a claimed unit is reissued (default 7200)")
    ap.add_argument("--chain", default="", help="optional chain override for target mode")
    ap.add_argument("--bloodhound", default=DEFAULT_BLOODHOUND)
    ap.add_argument("--solver-arg", action="append", default=[],
                    help="extra flag passed to bloodhound target by workers (repeatable)")
    args = ap.parse_args()
    if args.unit <= 0:
        ap.error("--unit must be positive")

    pool = Pool(args)
    httpd = ThreadingHTTPServer((args.bind, args.port), make_handler(pool))
    httpd.daemon_threads = True
    print("coordinator listening on http://%s:%d  (state: %s)" % (
        args.bind, args.port, os.path.abspath(args.state)))
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        print("\nshutting down")


if __name__ == "__main__":
    main()
