#include <cstdlib>

#include "dpilite/http.h"
#include "test_framework.h"
#include "test_helpers.h"

using namespace dpilite;

static std::optional<std::string> host_of(const std::string& s) {
    const Bytes b = bytes_of(s);
    return extract_http_host(b.data(), b.size());
}

TEST(http_basic_host) {
    auto h = host_of("GET /index.html HTTP/1.1\r\nHost: Example.com\r\nUser-Agent: x\r\n\r\n");
    CHECK(h && *h == "example.com");
}

TEST(http_header_name_case_insensitive) {
    auto h = host_of("POST /a HTTP/1.1\r\nUser-Agent: x\r\nhOsT:   api.example.org  \r\n\r\n");
    CHECK(h && *h == "api.example.org");
}

TEST(http_port_is_stripped) {
    auto h = host_of("GET / HTTP/1.1\r\nHost: example.com:8080\r\n\r\n");
    CHECK(h && *h == "example.com");
}

TEST(http_ipv6_literal_keeps_brackets) {
    auto h = host_of("GET / HTTP/1.1\r\nHost: [2001:db8::1]:8080\r\n\r\n");
    CHECK(h && *h == "[2001:db8::1]");
}

TEST(http_bare_lf_line_endings) {
    auto h = host_of("GET / HTTP/1.0\nHost: a.example\n\n");
    CHECK(h && *h == "a.example");
}

TEST(http_all_methods) {
    for (const char* m : {"GET", "POST", "PUT", "DELETE", "HEAD", "OPTIONS", "PATCH", "CONNECT", "TRACE"}) {
        auto h = host_of(std::string(m) + " / HTTP/1.1\r\nHost: m.example\r\n\r\n");
        CHECK(h && *h == "m.example");
    }
}

TEST(http_no_host_header) {
    CHECK(!host_of("GET / HTTP/1.0\r\nUser-Agent: x\r\n\r\n"));
}

TEST(http_host_after_blank_line_is_body) {
    CHECK(!host_of("POST / HTTP/1.1\r\nContent-Length: 20\r\n\r\nHost: sneaky.example\r\n"));
}

TEST(http_not_a_request) {
    CHECK(!host_of("HTTP/1.1 200 OK\r\nHost: a.com\r\n\r\n"));
    CHECK(!host_of("FOO / HTTP/1.1\r\nHost: a.com\r\n\r\n"));
    CHECK(!host_of("GET / SMTP\r\nHost: a.com\r\n\r\n"));
    CHECK(!host_of("random text with Host: a.com inside"));
    CHECK(!host_of(""));
}

TEST(http_incomplete_headers) {
    // Host line has not been terminated yet, so the value may be cut short
    CHECK(!host_of("GET / HTTP/1.1\r\nHost: exam"));
    CHECK(!host_of("GET / HTTP/1.1\r\n"));
    CHECK(!host_of("GET"));
}

TEST(http_every_prefix_is_safe) {
    const std::string full = "GET / HTTP/1.1\r\nHost: example.com\r\nAccept: */*\r\n\r\n";
    for (size_t n = 0; n <= full.size(); ++n) {
        auto h = host_of(full.substr(0, n));
        if (h) CHECK(*h == "example.com");  // never a partial name
    }
}

TEST(http_invalid_host_value) {
    CHECK(!host_of("GET / HTTP/1.1\r\nHost: bad host.com\r\n\r\n"));
    CHECK(!host_of("GET / HTTP/1.1\r\nHost: \r\n\r\n"));
    CHECK(!host_of("GET / HTTP/1.1\r\nHost: a<b>.com\r\n\r\n"));
}

TEST(http_garbage_never_crashes) {
    std::srand(4242);
    for (int i = 0; i < 100000; ++i) {
        Bytes b(static_cast<size_t>(std::rand() % 200));
        for (auto& x : b) x = static_cast<uint8_t>(std::rand());
        if (i % 3 == 0 && b.size() >= 22) {
            const Bytes pre = bytes_of("GET / HTTP/1.1\r\nHost: ");
            std::copy(pre.begin(), pre.end(), b.begin());
        }
        extract_http_host(b.data(), b.size());
    }
    CHECK(true);
}
