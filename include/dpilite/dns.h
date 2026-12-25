#pragma once
#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>

namespace dpilite {

// Returns the name from the FIRST question of a DNS message (a UDP payload), or nullopt.
// The name is lower-cased with no trailing dot. Truncated or invalid messages, a root name,
// more than 8 compression pointers, or a name over 253 characters all give nullopt.
std::optional<std::string> extract_dns_query_name(const uint8_t* data, size_t len);

}  // namespace dpilite
