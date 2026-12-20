#pragma once
#include <cstdint>
#include <string>

// Recovery checkpoint metadata. Only public progress/configuration fields and a
// hash of the full configuration are stored; phrases, passphrases and keys are
// never written to the checkpoint file.
struct CheckpointState {
    int version = 1;
    std::string mode;
    std::string chain;
    std::string address_type;
    std::string paths;
    std::string config_hash;
    uint64_t nwords = 0;
    uint64_t cs_bits = 0;
    uint64_t total = 0;
    uint64_t start = 0;
    uint64_t count = 0;
    uint64_t done = 0;             // completed candidate counters from start
    uint64_t next_counter = 0;     // absolute next counter (= start + done)
    uint64_t checksum_matches = 0;
    uint64_t matches_written = 0;
};

std::string checkpoint_config_hash(const std::string &canonical_config);
bool checkpoint_load(const std::string &path, CheckpointState &st, std::string &err);
bool checkpoint_save(const std::string &path, const CheckpointState &st, std::string &err);
bool checkpoint_exists(const std::string &path);
