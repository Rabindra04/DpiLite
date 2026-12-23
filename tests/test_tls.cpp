#include <cstdlib>

#include "dpilite/tls.h"
#include "test_framework.h"
#include "tls_builder.h"

using namespace dpilite;

static TlsStatus parse(const Bytes& b, std::string& sni) {
    return parse_client_hello(b.data(), b.size(), sni);
}

TEST(tls_basic_sni) {
    std::string sni;
    CHECK(parse(hello_with_sni("example.com"), sni) == TlsStatus::Found);
    CHECK(sni == "example.com");
}

TEST(tls_sni_is_lowercased) {
    std::string sni;
    CHECK(parse(hello_with_sni("WWW.Example.COM"), sni) == TlsStatus::Found);
    CHECK(sni == "www.example.com");
}

TEST(tls_no_sni_extension) {
    Bytes ext = other_ext(0x000a, 8);
    std::string sni;
    CHECK(parse(client_hello(&ext), sni) == TlsStatus::NoSni);
    CHECK(sni.empty());
}

TEST(tls_no_extensions_at_all) {
    std::string sni;
    CHECK(parse(client_hello(nullptr), sni) == TlsStatus::NoSni);
}

TEST(tls_sni_not_first_extension) {
    Bytes ext = other_ext(0x0017, 0);
    append(ext, other_ext(0x000a, 12));
    append(ext, sni_ext({{0, "later.example.org"}}));
    append(ext, other_ext(0x002b, 5));
    std::string sni;
    CHECK(parse(client_hello(&ext), sni) == TlsStatus::Found);
    CHECK(sni == "later.example.org");
}

TEST(tls_skips_non_host_name_entry) {
    Bytes ext = sni_ext({{7, "ignored.example"}, {0, "real.example"}});
    std::string sni;
    CHECK(parse(client_hello(&ext), sni) == TlsStatus::Found);
    CHECK(sni == "real.example");
}

TEST(tls_not_tls) {
    std::string sni;
    CHECK(parse(bytes_of("GET / HTTP/1.1\r\nHost: a.com\r\n\r\n"), sni) == TlsStatus::NotClientHello);
    // TLS application data record
    CHECK(parse(Bytes{0x17, 0x03, 0x03, 0x00, 0x05, 1, 2, 3, 4, 5}, sni) == TlsStatus::NotClientHello);
    // handshake record, but a ServerHello
    CHECK(parse(Bytes{0x16, 0x03, 0x03, 0x00, 0x04, 0x02, 0, 0, 0}, sni) == TlsStatus::NotClientHello);
}

TEST(tls_every_prefix_is_incomplete) {
    const Bytes full = hello_with_sni("example.com");
    std::string sni;
    for (size_t n = 0; n < full.size(); ++n) {
        Bytes cut(full.begin(), full.begin() + static_cast<long>(n));
        const TlsStatus st = parse_client_hello(cut.data(), cut.size(), sni);
        CHECK(st == TlsStatus::Incomplete);
    }
    CHECK(parse(full, sni) == TlsStatus::Found);
}

TEST(tls_inconsistent_lengths_are_malformed) {
    Bytes b = hello_with_sni("example.com");
    b[76] = 0xff;  // cipher suites length: 0xFFFF, far past the end of the record
    b[77] = 0xff;
    std::string sni;
    CHECK(parse(b, sni) == TlsStatus::Malformed);
}

TEST(tls_invalid_hostname_is_malformed) {
    std::string sni;
    CHECK(parse(hello_with_sni("bad host.com"), sni) == TlsStatus::Malformed);
    CHECK(parse(hello_with_sni(""), sni) == TlsStatus::Malformed);
    CHECK(parse(hello_with_sni(std::string(254, 'a')), sni) == TlsStatus::Malformed);
}

TEST(tls_garbage_never_crashes) {
    std::srand(12345);
    std::string sni;
    for (int i = 0; i < 100000; ++i) {
        Bytes b(static_cast<size_t>(std::rand() % 200));
        for (auto& x : b) x = static_cast<uint8_t>(std::rand());
        if (b.size() > 3 && i % 2) { b[0] = 0x16; b[1] = 3; b[2] = 1; }
        parse_client_hello(b.data(), b.size(), sni);
    }
    CHECK(true);
}

TEST(tls_mutated_hello_never_crashes) {
    const Bytes base = hello_with_sni("example.com");
    std::srand(777);
    std::string sni;
    for (int i = 0; i < 100000; ++i) {
        Bytes b = base;
        for (int k = 0; k < 3; ++k) b[static_cast<size_t>(std::rand()) % b.size()] = static_cast<uint8_t>(std::rand());
        parse_client_hello(b.data(), b.size(), sni);
    }
    CHECK(true);
}
