#pragma once
#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>

namespace dpilite {

// Returns the name from the FIRST question of a DNS message (a UDP payload), or nullopt.
// See the long comment in src/dns.cpp for the exact rules the tests expect.
//
// This function is yours to write. Until you do, it returns nullopt for everything.
std::optional<std::string> extract_dns_query_name(const uint8_t* data, size_t len);

}  // namespace dpilite
