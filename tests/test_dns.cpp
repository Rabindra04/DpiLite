// DNS extractor tests. Built into their own binary (dpilite_dns_tests) so you can write
// src/dns.cpp at your own pace while the rest of the suite stays green.
#include <cstdlib>

#include "dpilite/dns.h"
#include "dpilite/flow_table.h"
#include "test_framework.h"
#include "test_helpers.h"

using namespace dpilite;

static Bytes header(uint16_t qd, uint16_t an = 0, uint16_t flags = 0x0100) {
    Bytes b;
    put16(b, 0xbeef); put16(b, flags); put16(b, qd); put16(b, an); put16(b, 0); put16(b, 0);
    return b;
}

static Bytes name_of(const std::vector<std::string>& labels) {
    Bytes b;
    for (const auto& l : labels) {
        put8(b, static_cast<uint8_t>(l.size()));
        append(b, bytes_of(l));
    }
    put8(b, 0);
    return b;
}

static Bytes query(const std::vector<std::string>& labels, uint16_t qtype = 1) {
    Bytes b = header(1);
    append(b, name_of(labels));
    put16(b, qtype); put16(b, 1);
    return b;
}

static std::optional<std::string> name_in(const Bytes& b) { return extract_dns_query_name(b.data(), b.size()); }

TEST(dns_simple_name) {
    auto n = name_in(query({"www", "example", "com"}));
    CHECK(n && *n == "www.example.com");
}

TEST(dns_name_is_lowercased) {
    auto n = name_in(query({"WWW", "Example", "COM"}, 28));
    CHECK(n && *n == "www.example.com");
}

TEST(dns_response_with_compressed_answer) {
    Bytes b = header(1, 1, 0x8180);
    append(b, name_of({"example", "org"}));
    put16(b, 1); put16(b, 1);
    put8(b, 0xc0); put8(b, 12);  // answer name: pointer to the question name
    put16(b, 1); put16(b, 1); put32(b, 60); put16(b, 4);
    put32(b, 0x5db8d822);
    auto n = name_in(b);
    CHECK(n && *n == "example.org");
}

TEST(dns_qdcount_zero) {
    Bytes b = header(0);
    append(b, name_of({"example", "com"}));
    put16(b, 1); put16(b, 1);
    CHECK(!name_in(b));
}

TEST(dns_root_name_is_rejected) {
    CHECK(!name_in(query({})));
}

TEST(dns_every_truncation_is_rejected) {
    const Bytes full = query({"www", "example", "com"});
    for (size_t n = 0; n < full.size(); ++n) {
        const Bytes cut(full.begin(), full.begin() + static_cast<long>(n));
        CHECK(!name_in(cut));
    }
    CHECK(name_in(full).has_value());
}

TEST(dns_pointer_to_later_bytes) {
    // The question name is a pointer to a name stored after QTYPE/QCLASS.
    Bytes b = header(1);
    put8(b, 0xc0); put8(b, 12 + 2 + 4);  // pointer at offset 12 -> offset 18
    put16(b, 1); put16(b, 1);            // QTYPE, QCLASS at 14..17
    append(b, name_of({"far", "away", "net"}));
    auto n = name_in(b);
    CHECK(n && *n == "far.away.net");
}

TEST(dns_label_then_pointer) {
    // "www" followed by a pointer to "example.com" stored after the question
    Bytes b = header(1);
    put8(b, 3); append(b, bytes_of("www"));
    put8(b, 0xc0); put8(b, 12 + 6 + 4);
    put16(b, 1); put16(b, 1);
    append(b, name_of({"example", "com"}));
    auto n = name_in(b);
    CHECK(n && *n == "www.example.com");
}

TEST(dns_pointer_loops_terminate) {
    Bytes self = header(1);
    put8(self, 0xc0); put8(self, 12);  // points at itself
    put16(self, 1); put16(self, 1);
    CHECK(!name_in(self));

    Bytes two = header(1);
    put8(two, 0xc0); put8(two, 14);   // offset 12 -> 14
    put8(two, 0xc0); put8(two, 12);   // offset 14 -> 12
    put16(two, 1); put16(two, 1);
    CHECK(!name_in(two));
}

TEST(dns_pointer_out_of_range) {
    Bytes b = header(1);
    put8(b, 0xc0); put8(b, 0xff);
    put16(b, 1); put16(b, 1);
    CHECK(!name_in(b));
}

TEST(dns_reserved_label_bits_rejected) {
    for (uint8_t lead : {0x40, 0x80}) {
        Bytes b = header(1);
        put8(b, lead); put8(b, 'a'); put8(b, 0);
        put16(b, 1); put16(b, 1);
        CHECK(!name_in(b));
    }
}

TEST(dns_name_length_limit) {
    // 4 labels of 63 = 255 chars with dots (>253): rejected. 3 of 63 + one of 61 = 253: accepted.
    const std::string l63(63, 'a');
    CHECK(!name_in(query({l63, l63, l63, l63})));
    auto ok = name_in(query({l63, l63, l63, std::string(61, 'b')}));
    CHECK(ok && ok->size() == 253);
}

TEST(dns_label_characters) {
    auto u = name_in(query({"_dmarc", "example", "com"}, 16));
    CHECK(u && *u == "_dmarc.example.com");
    CHECK(!name_in(query({"bad name", "com"})));
    Bytes ctl = query({"a\x01" "b", "com"});
    CHECK(!name_in(ctl));
    CHECK(!name_in(query({"a.b", "com"})));  // a dot inside a label
}

TEST(dns_garbage_never_crashes) {
    std::srand(99);
    for (int i = 0; i < 100000; ++i) {
        Bytes b(static_cast<size_t>(std::rand() % 120));
        for (auto& x : b) x = static_cast<uint8_t>(std::rand());
        if (b.size() >= 12 && i % 2) { b[4] = 0; b[5] = 1; }
        extract_dns_query_name(b.data(), b.size());
    }
    CHECK(true);
}

TEST(dns_flow_table_classifies_udp_53) {
    FlowTable t;
    const Bytes frame = udp_frame(IP_A, 53000, IP_B, 53, query({"Mail", "Example", "com"}));
    const ParsedPacket p = must_parse(frame);
    FlowEntry* e = t.observe(p, frame.data(), static_cast<uint32_t>(frame.size()), 1);
    CHECK(e && e->app == AppProto::Dns && e->hostname == "mail.example.com");
    CHECK(t.stats().dns == 1);
}
