#include "checkpoint.h"
#include "encoding.h"
#include "util.h"
#include <openssl/evp.h>
#include <cstdio>
#include <fstream>
#include <sstream>

namespace {

bool parse_u64_field(const std::string &s, uint64_t &out) {
    return parse_u64(s, out);
}

bool get_field(const std::string &line, const std::string &key, std::string &val) {
    if (line.size() < key.size() + 1) return false;
    if (line.compare(0, key.size(), key) != 0 || line[key.size()] != '=') return false;
    val = line.substr(key.size() + 1);
    return true;
}

} // namespace

std::string checkpoint_config_hash(const std::string &canonical_config) {
    unsigned char digest[32];
    unsigned int len = 0;
    if (EVP_Digest(canonical_config.data(), canonical_config.size(), digest, &len,
                   EVP_sha256(), nullptr) != 1 || len != 32)
        return std::string();
    return hex32(digest, sizeof(digest));
}

bool checkpoint_exists(const std::string &path) {
    if (path.empty()) return false;
    std::ifstream f(path);
    return f.good();
}

bool checkpoint_load(const std::string &path, CheckpointState &st, std::string &err) {
    std::ifstream f(path);
    if (!f) { err = "cannot open checkpoint: " + path; return false; }
    CheckpointState out;
    bool have_version = false, have_hash = false;
    std::string line;
    while (std::getline(f, line)) {
        if (!line.empty() && line.back() == '\r') line.pop_back();
        if (line.empty() || line[0] == '#') continue;
        std::string val;
        if (get_field(line, "version", val)) {
            uint64_t v = 0;
            if (!parse_u64_field(val, v) || v != 1) { err = "unsupported checkpoint version"; return false; }
            out.version = (int)v; have_version = true;
        } else if (get_field(line, "config_hash", val)) {
            if (val.size() != 64) { err = "invalid checkpoint config_hash"; return false; }
            out.config_hash = val; have_hash = true;
        } else if (get_field(line, "mode", val)) out.mode = val;
        else if (get_field(line, "chain", val)) out.chain = val;
        else if (get_field(line, "address_type", val)) out.address_type = val;
        else if (get_field(line, "paths", val)) out.paths = val;
        else if (get_field(line, "nwords", val)) { if (!parse_u64_field(val, out.nwords)) { err = "invalid checkpoint nwords"; return false; } }
        else if (get_field(line, "cs_bits", val)) { if (!parse_u64_field(val, out.cs_bits)) { err = "invalid checkpoint cs_bits"; return false; } }
        else if (get_field(line, "total", val)) { if (!parse_u64_field(val, out.total)) { err = "invalid checkpoint total"; return false; } }
        else if (get_field(line, "start", val)) { if (!parse_u64_field(val, out.start)) { err = "invalid checkpoint start"; return false; } }
        else if (get_field(line, "count", val)) { if (!parse_u64_field(val, out.count)) { err = "invalid checkpoint count"; return false; } }
        else if (get_field(line, "done", val)) { if (!parse_u64_field(val, out.done)) { err = "invalid checkpoint done"; return false; } }
        else if (get_field(line, "next_counter", val)) { if (!parse_u64_field(val, out.next_counter)) { err = "invalid checkpoint next_counter"; return false; } }
        else if (get_field(line, "checksum_matches", val)) { if (!parse_u64_field(val, out.checksum_matches)) { err = "invalid checkpoint checksum_matches"; return false; } }
        else if (get_field(line, "matches_written", val)) { if (!parse_u64_field(val, out.matches_written)) { err = "invalid checkpoint matches_written"; return false; } }
    }
    if (!have_version || !have_hash) { err = "checkpoint is missing required metadata"; return false; }
    if (out.done > out.count) { err = "checkpoint done exceeds count"; return false; }
    if (out.next_counter != out.start + out.done) { err = "checkpoint next_counter does not match start+done"; return false; }
    st = out;
    return true;
}

bool checkpoint_save(const std::string &path, const CheckpointState &st, std::string &err) {
    std::string tmp = path + ".tmp";
    {
        std::ofstream f(tmp, std::ios::binary | std::ios::trunc);
        if (!f) { err = "cannot write checkpoint: " + tmp; return false; }
        f << "# bloodhound checkpoint v1 (contains no phrases, passphrases or keys)\n";
        f << "version=" << st.version << "\n";
        f << "mode=" << st.mode << "\n";
        f << "chain=" << st.chain << "\n";
        f << "address_type=" << st.address_type << "\n";
        f << "paths=" << st.paths << "\n";
        f << "nwords=" << st.nwords << "\n";
        f << "cs_bits=" << st.cs_bits << "\n";
        f << "total=" << st.total << "\n";
        f << "start=" << st.start << "\n";
        f << "count=" << st.count << "\n";
        f << "done=" << st.done << "\n";
        f << "next_counter=" << st.next_counter << "\n";
        f << "checksum_matches=" << st.checksum_matches << "\n";
        f << "matches_written=" << st.matches_written << "\n";
        f << "config_hash=" << st.config_hash << "\n";
        if (!f) { err = "failed writing checkpoint: " + tmp; return false; }
    }
    if (std::rename(tmp.c_str(), path.c_str()) != 0) {
        std::remove(tmp.c_str());
        err = "failed to replace checkpoint: " + path;
        return false;
    }
    return true;
}
