#pragma once
#include <string>

namespace bloodhound {
bool metal_available();
}

bool run_fe_selftest(const std::string &exe, int n);
bool run_secp_selftest(const std::string &exe, int n);
