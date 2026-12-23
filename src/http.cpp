#include "dpilite/http.h"

#include <algorithm>
#include <string_view>

namespace dpilite {

namespace {

constexpr size_t kMaxScan = 8192;
constexpr size_t kMaxHostLen = 253;

constexpr std::string_view kMethods[] = {"GET",  "POST",    "PUT",   "DELETE", "HEAD",
                                         "OPTIONS", "PATCH", "CONNECT", "TRACE"};

bool starts_with_method(std::string_view s) {
    for (std::string_view m : kMethods) {
        if (s.size() > m.size() && s.substr(0, m.size()) == m && s[m.size()] == ' ') return true;
    }
    return false;
}

char lower(char c) { return (c >= 'A' && c <= 'Z') ? static_cast<char>(c - 'A' + 'a') : c; }

bool iequals(std::string_view a, std::string_view b) {
    if (a.size() != b.size()) return false;
    for (size_t i = 0; i < a.size(); ++i)
        if (lower(a[i]) != lower(b[i])) return false;
    return true;
}

std::string_view trim(std::string_view s) {
    while (!s.empty() && (s.front() == ' ' || s.front() == '\t')) s.remove_prefix(1);
    while (!s.empty() && (s.back() == ' ' || s.back() == '\t')) s.remove_suffix(1);
    return s;
}

bool is_host_char(char c) {
    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
           c == '-' || c == '.' || c == '_' || c == '[' || c == ']' || c == ':';
}

bool all_digits(std::string_view s) {
    if (s.empty()) return false;
    for (char c : s)
        if (c < '0' || c > '9') return false;
    return true;
}

std::optional<std::string> normalize_host(std::string_view v) {
    if (v.empty()) return std::nullopt;

    if (v.front() == '[') {  // IPv6 literal, optionally followed by :port
        const size_t close = v.find(']');
        if (close == std::string_view::npos) return std::nullopt;
        std::string_view rest = v.substr(close + 1);
        if (!rest.empty() && !(rest.front() == ':' && all_digits(rest.substr(1)))) return std::nullopt;
        v = v.substr(0, close + 1);
    } else {
        const size_t colon = v.rfind(':');
        if (colon != std::string_view::npos) {
            if (!all_digits(v.substr(colon + 1))) return std::nullopt;
            v = v.substr(0, colon);
        }
    }

    if (v.empty() || v.size() > kMaxHostLen) return std::nullopt;
    std::string out;
    out.reserve(v.size());
    for (char c : v) {
        if (!is_host_char(c)) return std::nullopt;
        out.push_back(lower(c));
    }
    return out;
}

}  // namespace

std::optional<std::string> extract_http_host(const uint8_t* data, size_t len) {
    if (data == nullptr || len == 0) return std::nullopt;
    const std::string_view s(reinterpret_cast<const char*>(data), std::min(len, kMaxScan));
    if (!starts_with_method(s)) return std::nullopt;

    size_t pos = 0;
    bool request_line = true;
    while (pos < s.size()) {
        const size_t nl = s.find('\n', pos);
        if (nl == std::string_view::npos) return std::nullopt;  // header block continues past this buffer
        std::string_view line = s.substr(pos, nl - pos);
        pos = nl + 1;
        if (!line.empty() && line.back() == '\r') line.remove_suffix(1);

        if (request_line) {
            request_line = false;
            if (line.find(" HTTP/1.") == std::string_view::npos) return std::nullopt;
            continue;
        }
        if (line.empty()) return std::nullopt;  // blank line = end of headers, and no Host seen

        const size_t colon = line.find(':');
        if (colon == std::string_view::npos) continue;
        if (!iequals(line.substr(0, colon), "host")) continue;
        return normalize_host(trim(line.substr(colon + 1)));
    }
    return std::nullopt;
}

}  // namespace dpilite
