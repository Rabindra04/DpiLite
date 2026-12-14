#pragma once
#include <array>
#include <cstddef>
#include <cstdint>
#include <string>

namespace dpilite {

// IPv4 or IPv6 address in one fixed-size value type (v4 uses the first 4 bytes).
struct IpAddr {
    std::array<uint8_t, 16> b{};
    bool v6 = false;

    bool operator==(const IpAddr& o) const { return v6 == o.v6 && b == o.b; }
    bool operator!=(const IpAddr& o) const { return !(*this == o); }
    bool operator<(const IpAddr& o) const {
        if (v6 != o.v6) return v6 < o.v6;
        return b < o.b;
    }
    std::string str() const;  // dotted quad, or RFC 5952-style compressed IPv6
};

enum class ParseStatus : uint8_t {
    Ok,
    Truncated,    // ran out of bytes mid-header
    Malformed,    // header fields are self-inconsistent
    Unsupported,  // valid but not something we parse (ARP, LLC, unknown link type...)
};

const char* to_string(ParseStatus s);

constexpr uint8_t PROTO_ICMP = 1;
constexpr uint8_t PROTO_TCP = 6;
constexpr uint8_t PROTO_UDP = 17;
constexpr uint8_t PROTO_ICMPV6 = 58;

constexpr uint8_t TCP_FIN = 0x01;
constexpr uint8_t TCP_SYN = 0x02;
constexpr uint8_t TCP_RST = 0x04;
constexpr uint8_t TCP_PSH = 0x08;
constexpr uint8_t TCP_ACK = 0x10;

struct ParsedPacket {
    // Layer 2
    uint16_t ethertype = 0;
    bool has_vlan = false;
    uint16_t vlan_id = 0;

    // Layer 3
    bool has_ip = false;
    IpAddr src, dst;
    uint8_t ttl = 0;
    uint8_t l4_proto = 0;      // final protocol after IPv6 extension headers
    bool is_fragment = false;  // any fragment (first or later)

    // Layer 4 (valid when has_l4)
    bool has_l4 = false;       // TCP or UDP header was parsed
    uint16_t src_port = 0;
    uint16_t dst_port = 0;
    uint8_t tcp_flags = 0;
    uint32_t tcp_seq = 0;
    uint32_t tcp_ack = 0;

    // Application payload, as an offset into the original buffer.
    // Always satisfies payload_offset + payload_len <= buffer length.
    size_t payload_offset = 0;
    size_t payload_len = 0;

    bool is_tcp() const { return has_l4 && l4_proto == PROTO_TCP; }
    bool is_udp() const { return has_l4 && l4_proto == PROTO_UDP; }
};

// Parses one captured frame. Never reads outside [data, data+len).
// `linktype` is the pcap link type (Ethernet, Linux cooked, raw IP).
// On non-Ok status, `out` holds whatever was parsed before the failure.
ParseStatus parse_packet(const uint8_t* data, size_t len, uint32_t linktype, ParsedPacket& out);

}  // namespace dpilite
