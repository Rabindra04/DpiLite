#pragma once
// Builders for synthetic packets, shared by all test files.
#include <cstdint>
#include <cstdio>
#include <string>
#include <utility>
#include <vector>

#include "test_framework.h"
#include "dpilite/packet.h"
#include "dpilite/pcap_reader.h"

using Bytes = std::vector<uint8_t>;

inline void put8(Bytes& b, uint8_t v) { b.push_back(v); }
inline void put16(Bytes& b, uint16_t v) { b.push_back(static_cast<uint8_t>(v >> 8)); b.push_back(static_cast<uint8_t>(v & 0xff)); }
inline void put32(Bytes& b, uint32_t v) { put16(b, static_cast<uint16_t>(v >> 16)); put16(b, static_cast<uint16_t>(v & 0xffff)); }
inline void append(Bytes& b, const Bytes& o) { b.insert(b.end(), o.begin(), o.end()); }

inline Bytes payload_of(size_t n) {
    Bytes p(n);
    for (size_t i = 0; i < n; ++i) p[i] = static_cast<uint8_t>('a' + i % 26);
    return p;
}

inline Bytes tcp_seg(uint16_t sp, uint16_t dp, uint8_t flags, const Bytes& payload) {
    Bytes b;
    put16(b, sp); put16(b, dp); put32(b, 1000); put32(b, 2000);
    put8(b, 5 << 4); put8(b, flags); put16(b, 65535); put16(b, 0); put16(b, 0);
    append(b, payload);
    return b;
}

inline Bytes udp_dgram(uint16_t sp, uint16_t dp, const Bytes& payload) {
    Bytes b;
    put16(b, sp); put16(b, dp); put16(b, static_cast<uint16_t>(8 + payload.size())); put16(b, 0);
    append(b, payload);
    return b;
}

inline Bytes ipv4(uint32_t src, uint32_t dst, uint8_t proto, const Bytes& l4, uint16_t frag = 0) {
    Bytes b;
    put8(b, 0x45); put8(b, 0); put16(b, static_cast<uint16_t>(20 + l4.size()));
    put16(b, 1); put16(b, frag); put8(b, 64); put8(b, proto); put16(b, 0);
    put32(b, src); put32(b, dst);
    append(b, l4);
    return b;
}

inline Bytes ipv6(const Bytes& src, const Bytes& dst, uint8_t next, const Bytes& rest) {
    Bytes b;
    put32(b, 0x60000000); put16(b, static_cast<uint16_t>(rest.size())); put8(b, next); put8(b, 64);
    append(b, src);
    append(b, dst);
    append(b, rest);
    return b;
}

// Ethernet frame; `tags` are (TPID, VLAN id) pairs, outermost first.
inline Bytes eth(uint16_t ethertype, const Bytes& l3,
                 const std::vector<std::pair<uint16_t, uint16_t>>& tags = {}) {
    Bytes b(12, 0xaa);
    for (const auto& t : tags) { put16(b, t.first); put16(b, t.second); }
    put16(b, ethertype);
    append(b, l3);
    return b;
}

inline Bytes v6addr(uint16_t last) {
    Bytes a = {0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0};
    a[14] = static_cast<uint8_t>(last >> 8);
    a[15] = static_cast<uint8_t>(last & 0xff);
    return a;
}

inline const uint32_t IP_A = (192u << 24) | (168u << 16) | (1u << 8) | 100u;
inline const uint32_t IP_B = (93u << 24) | (184u << 16) | (216u << 8) | 34u;

inline dpilite::ParseStatus parse_eth(const Bytes& f, dpilite::ParsedPacket& p) {
    return dpilite::parse_packet(f.data(), f.size(), dpilite::LINKTYPE_ETHERNET, p);
}

inline Bytes bytes_of(const std::string& s) { return Bytes(s.begin(), s.end()); }

// A full Ethernet+IPv4+TCP frame carrying `payload`, from (src:sport) to (dst:dport).
inline Bytes tcp_frame(uint32_t src, uint16_t sport, uint32_t dst, uint16_t dport,
                       uint8_t flags, const Bytes& payload) {
    return eth(0x0800, ipv4(src, dst, 6, tcp_seg(sport, dport, flags, payload)));
}

// A full Ethernet+IPv4+UDP frame carrying `payload`.
inline Bytes udp_frame(uint32_t src, uint16_t sport, uint32_t dst, uint16_t dport, const Bytes& payload) {
    return eth(0x0800, ipv4(src, dst, 17, udp_dgram(sport, dport, payload)));
}

// Applies `parse_eth` and returns the parsed packet; the test fails loudly if parsing fails.
inline dpilite::ParsedPacket must_parse(const Bytes& frame) {
    dpilite::ParsedPacket p;
    if (parse_eth(frame, p) != dpilite::ParseStatus::Ok) {
        std::printf("    FAIL must_parse: frame did not parse\n");
        ++g_failures;
    }
    return p;
}
