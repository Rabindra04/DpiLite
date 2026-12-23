#pragma once
#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>

namespace dpilite {

// If `data` starts an HTTP/1.x request, returns its Host header value: lower-cased, with any
// ":port" removed (an IPv6 literal keeps its brackets, e.g. "[::1]").
//
// Returns nullopt when it is not an HTTP request, when the header block is not complete in
// this buffer, when there is no Host header, or when the value is not a plausible host name.
// Never reads outside [data, data+len). Only the first 8 KiB are examined.
std::optional<std::string> extract_http_host(const uint8_t* data, size_t len);

}  // namespace dpilite
