#!/usr/bin/env python3
"""Worker for the bloodhound distributed pool prototype.

Claims disjoint [start, count) units from pool/coordinator.py, runs the normal
bloodhound target solver on that range, and reports either a clean no-match or
a found phrase (which the coordinator re-verifies against the target).

A worker never receives seed phrases from the coordinator and only searches
the target/template the coordinator was started with. Use only on wallets you
own or are explicitly authorized to test.

Usage:
  ./pool/worker.py --server http://127.0.0.1:8787 --id worker-1 \
      [--bloodhound ./bloodhound] [--workdir ./pool/work-worker-1] [--once]
"""

import argparse
import json
import os
import re
import subprocess
import sys
import time
import urllib.error
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
DEFAULT_BLOODHOUND = os.path.normpath(os.path.join(HERE, "..", "bloodhound"))

RE_PHRASE = re.compile(r"^phrase:\s*(.+)$", re.M)
RE_SCANNED = re.compile(r"No match in scanned range\.\s*scanned=(\d+)")
RE_RATE = re.compile(r"rate=([0-9.]+)\s*MH/s")


def post_json(url, obj, tries=5):
    data = json.dumps(obj).encode()
    last = None
    for i in range(tries):
        try:
            req = urllib.request.Request(
                url, data=data, headers={"Content-Type": "application/json"}
            )
            with urllib.request.urlopen(req, timeout=30) as r:
                return r.status, json.loads(r.read().decode() or "{}")
        except urllib.error.HTTPError as e:
            body = e.read().decode()
            try:
                return e.code, json.loads(body or "{}")
            except Exception:
                return e.code, {"error": body}
        except Exception as exc:  # network hiccup: retry the same report
            last = exc
            time.sleep(1 + i)
    raise SystemExit("could not reach coordinator at %s: %s" % (url, last))


def get_json(url, tries=5):
    last = None
    for i in range(tries):
        try:
            with urllib.request.urlopen(url, timeout=30) as r:
                if r.status == 204:
                    return 204, None
                return r.status, json.loads(r.read().decode() or "{}")
        except urllib.error.HTTPError as e:
            return e.code, None
        except Exception as exc:
            last = exc
            time.sleep(1 + i)
    raise SystemExit("could not reach coordinator at %s: %s" % (url, last))


def run_unit(bh, work, logdir):
    cmd = [
        bh, "target",
        "--target", work["target"],
        "--template", work["template"],
        "--start", str(work["start"]),
        "--count", str(work["count"]),
        "--quiet",
    ]
    if work.get("chain"):
        cmd += ["--chain", work["chain"]]
    cmd += list(work.get("solver_args") or [])

    t0 = time.time()
    p = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                       text=True)
    elapsed = time.time() - t0
    out = p.stdout or ""

    if logdir:
        try:
            os.makedirs(logdir, exist_ok=True)
            with open(os.path.join(logdir, "unit-%d.log" % work["unit"]), "w") as f:
                f.write("cmd: %s\nrc=%d elapsed=%.2fs\n\n%s" % (
                    " ".join(cmd), p.returncode, elapsed, out))
        except OSError:
            pass

    if p.returncode == 0 and "*** MATCH ***" in out:
        m = RE_PHRASE.search(out)
        if not m:
            return {"error": "solver reported MATCH without a phrase"}
        return {"found": True, "phrase": m.group(1).strip(), "elapsed": elapsed}
    m = RE_SCANNED.search(out)
    if p.returncode == 1 and m:
        scanned = int(m.group(1))
        if scanned == work["count"]:
            r = RE_RATE.search(out)
            return {"no_match": True, "scanned": scanned, "elapsed": elapsed,
                    "rate": float(r.group(1)) if r else None}
        return {"error": "partial scan: %d of %d" % (scanned, work["count"]),
                "elapsed": elapsed}
    tail = " | ".join(out.strip().splitlines()[-2:])[:280]
    return {"error": "solver rc=%d: %s" % (p.returncode, tail), "elapsed": elapsed}


def main():
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--server", required=True, help="coordinator base URL, e.g. http://127.0.0.1:8787")
    ap.add_argument("--id", default=None, help="worker id (default: hostname-pid)")
    ap.add_argument("--bloodhound", default=DEFAULT_BLOODHOUND)
    ap.add_argument("--workdir", default="", help="optional directory for per-unit solver logs")
    ap.add_argument("--once", action="store_true", help="claim and run at most one unit, then exit")
    args = ap.parse_args()

    server = args.server.rstrip("/")
    bh = os.path.abspath(args.bloodhound)
    wid = args.id or ("%s-%d" % (os.uname().nodename, os.getpid()))
    if not os.path.exists(bh):
        sys.exit("bloodhound binary not found: %s" % bh)

    done = 0
    while True:
        code, work = get_json("%s/work?worker=%s" % (server, wid))
        if code == 204 or work is None:
            print("[%s] no work left" % wid)
            break
        if work.get("solved"):
            print("[%s] job already solved" % wid)
            break

        u, start, count = work["unit"], work["start"], work["count"]
        print("[%s] unit %d: start=%d count=%d" % (wid, u, start, count), flush=True)
        rep = run_unit(bh, work, args.workdir)
        rep["worker"] = wid
        rep["unit"] = u

        sc, resp = post_json(server + "/result", rep)
        if rep.get("found"):
            print("[%s] unit %d FOUND phrase (coordinator verified=%s): %s" % (
                wid, u, resp.get("verified"), rep.get("phrase")), flush=True)
            if resp.get("verified"):
                break
        elif rep.get("no_match"):
            rate = rep.get("rate")
            print("[%s] unit %d done: %d candidates in %.1fs%s" % (
                wid, u, rep["scanned"], rep.get("elapsed") or 0,
                (" (%.2f MH/s)" % rate) if rate is not None else ""), flush=True)
        else:
            print("[%s] unit %d failed (requeued): %s" % (wid, u, rep.get("error")), flush=True)

        done += 1
        if args.once:
            break
        if sc != 200 and not rep.get("error"):
            # e.g. 409 unit already done; keep asking for the next one
            continue

    print("[%s] worker exiting after %d unit(s)" % (wid, done))


if __name__ == "__main__":
    main()
