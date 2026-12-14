#include "dpilite/packet.h"

#include <algorithm>
#include <cstdio>

#include "dpilite/endian.h"
#include "dpilite/pcap_reader.h"

namespace dpilite {

namespace {

constexpr uint16_t ET_IPV4 = 0x0800;
constexpr uint16_t ET_IPV6 = 0x86DD;
constexpr uint16_t ET_VLAN = 0x8100;
constexpr uint16_t ET_QINQ = 0x88A8;
constexpr uint16_t ET_QINQ_OLD = 0x9100;

constexpr int MAX_VLAN_TAGS = 2;
constexpr int MAX_V6_EXT_HEADERS = 8;

bool is_vlan_type(uint16_t et) {
    return et == ET_VLAN || et == ET_QINQ || et == ET_QINQ_OLD;
}

// `end` is the end of the IP payload (already clamped to the captured length), so
// Ethernet trailer padding is never mistaken for payload.
ParseStatus parse_tcp(const uint8_t* d, size_t off, size_t end, ParsedPacket& p) {
    if (end < off || end - off < 20) return ParseStatus::Truncated;
    const size_t hdr_len = static_cast<size_t>(d[off + 12] >> 4) * 4;
    if (hdr_len < 20) return ParseStatus::Malformed;
    if (end - off < hdr_len) return ParseStatus::Truncated;

    p.src_port = rd16(d + off);
    p.dst_port = rd16(d + off + 2);
    p.tcp_seq = rd32(d + off + 4);
    p.tcp_ack = rd32(d + off + 8);
    p.tcp_flags = d[off + 13];
    p.has_l4 = true;
    p.payload_offset = off + hdr_len;
    p.payload_len = end - p.payload_offset;
    return ParseStatus::Ok;
}

ParseStatus parse_udp(const uint8_t* d, size_t off, size_t end, ParsedPacket& p) {
    if (end < off || end - off < 8) return ParseStatus::Truncated;
    const size_t udp_len = rd16(d + off + 4);
    if (udp_len < 8) return ParseStatus::Malformed;

    p.src_port = rd16(d + off);
    p.dst_port = rd16(d + off + 2);
    p.has_l4 = true;
    const size_t udp_end = std::min(end, off + udp_len);
    p.payload_offset = off + 8;
    p.payload_len = udp_end - p.payload_offset;
    return ParseStatus::Ok;
}

ParseStatus parse_l4(uint8_t proto, const uint8_t* d, size_t off, size_t end, ParsedPacket& p) {
    p.l4_proto = proto;
    switch (proto) {
        case PROTO_TCP: return parse_tcp(d, off, end, p);
        case PROTO_UDP: return parse_udp(d, off, end, p);
        default:
            // ICMP and everything else: no ports, payload is whatever follows the IP header.
            p.payload_offset = off;
            p.payload_len = end > off ? end - off : 0;
            return ParseStatus::Ok;
    }
}

ParseStatus parse_ipv4(const uint8_t* d, size_t len, size_t off, ParsedPacket& p) {
    if (len < off || len - off < 20) return ParseStatus::Truncated;
    if ((d[off] >> 4) != 4) return ParseStatus::Malformed;
    const size_t ihl = static_cast<size_t>(d[off] & 0x0F) * 4;
    if (ihl < 20) return ParseStatus::Malformed;
    if (len - off < ihl) return ParseStatus::Truncated;

    const size_t total = rd16(d + off + 2);
    if (total < ihl) return ParseStatus::Malformed;
    const size_t end = std::min(len, off + total);

    p.has_ip = true;
    p.ttl = d[off + 8];
    p.l4_proto = d[off + 9];
    p.src.v6 = p.dst.v6 = false;
    std::copy(d + off + 12, d + off + 16, p.src.b.begin());
    std::copy(d + off + 16, d + off + 20, p.dst.b.begin());

    const uint16_t frag = rd16(d + off + 6);
    const bool more_frags = (frag & 0x2000) != 0;
    const uint16_t frag_off = frag & 0x1FFF;
    p.is_fragment = more_frags || frag_off != 0;
    if (frag_off != 0) {
        // Non-first fragment: no L4 header here. Reassembly is a later phase.
        return ParseStatus::Ok;
    }
    return parse_l4(p.l4_proto, d, off + ihl, end, p);
}

ParseStatus parse_ipv6(const uint8_t* d, size_t len, size_t off, ParsedPacket& p) {
    if (len < off || len - off < 40) return ParseStatus::Truncated;
    if ((d[off] >> 4) != 6) return ParseStatus::Malformed;

    const size_t payload_len = rd16(d + off + 4);
    // payload_len == 0 can mean a jumbo payload; fall back to the captured length.
    const size_t end = payload_len == 0 ? len : std::min(len, off + 40 + payload_len);

    p.has_ip = true;
    p.ttl = d[off + 7];  // hop limit
    p.src.v6 = p.dst.v6 = true;
    std::copy(d + off + 8, d + off + 24, p.src.b.begin());
    std::copy(d + off + 24, d + off + 40, p.dst.b.begin());

    uint8_t next = d[off + 6];
    size_t cur = off + 40;

    for (int i = 0; i < MAX_V6_EXT_HEADERS; ++i) {
        size_t hdr_len = 0;
        switch (next) {
            case 0:   // hop-by-hop
            case 43:  // routing
            case 60:  // destination options
                if (end < cur || end - cur < 8) return ParseStatus::Truncated;
                hdr_len = (static_cast<size_t>(d[cur + 1]) + 1) * 8;
                break;
            case 51:  // authentication header (length in 4-byte units, minus 2)
                if (end < cur || end - cur < 8) return ParseStatus::Truncated;
                hdr_len = (static_cast<size_t>(d[cur + 1]) + 2) * 4;
                break;
            case 44: {  // fragment header, always 8 bytes
                if (end < cur || end - cur < 8) return ParseStatus::Truncated;
                const uint16_t fo = rd16(d + cur + 2);
                p.is_fragment = true;
                next = d[cur];
                cur += 8;
                if ((fo >> 3) != 0) {  // non-first fragment: no L4 header
                    p.l4_proto = next;
                    return ParseStatus::Ok;
                }
                continue;
            }
            default:
                return parse_l4(next, d, cur, end, p);
        }
        if (end - cur < hdr_len) return ParseStatus::Truncated;
        next = d[cur];
        cur += hdr_len;
    }
    return ParseStatus::Malformed;  // absurd number of extension headers
}

ParseStatus parse_l3(uint16_t ethertype, const uint8_t* d, size_t len, size_t off, ParsedPacket& p) {
    p.ethertype = ethertype;
    if (ethertype == ET_IPV4) return parse_ipv4(d, len, off, p);
    if (ethertype == ET_IPV6) return parse_ipv6(d, len, off, p);
    return ParseStatus::Unsupported;
}

}  // namespace

const char* to_string(ParseStatus s) {
    switch (s) {
        case ParseStatus::Ok: return "ok";
        case ParseStatus::Truncated: return "truncated";
        case ParseStatus::Malformed: return "malformed";
        case ParseStatus::Unsupported: return "unsupported";
    }
    return "?";
}

std::string IpAddr::str() const {
    char buf[64];
    if (!v6) {
        std::snprintf(buf, sizeof(buf), "%u.%u.%u.%u", b[0], b[1], b[2], b[3]);
        return buf;
    }
    uint16_t g[8];
    for (int i = 0; i < 8; ++i) g[i] = rd16(b.data() + 2 * i);

    // Longest run of zero groups (length >= 2) gets compressed to "::".
    int best_start = -1, best_len = 0;
    for (int i = 0; i < 8;) {
        if (g[i] != 0) { ++i; continue; }
        int j = i;
        while (j < 8 && g[j] == 0) ++j;
        if (j - i > best_len) { best_start = i; best_len = j - i; }
        i = j;
    }
    if (best_len < 2) best_start = -1;

    std::string out;
    for (int i = 0; i < 8; ++i) {
        if (i == best_start) {
            out += "::";
            i += best_len - 1;
            continue;
        }
        if (!out.empty() && out.back() != ':') out += ':';
        std::snprintf(buf, sizeof(buf), "%x", g[i]);
        out += buf;
    }
    return out;
}

ParseStatus parse_packet(const uint8_t* d, size_t len, uint32_t linktype, ParsedPacket& p) {
    p = ParsedPacket{};

    switch (linktype) {
        case LINKTYPE_ETHERNET: {
            if (len < 14) return ParseStatus::Truncated;
            uint16_t et = rd16(d + 12);
            size_t off = 14;
            int tags = 0;
            while (is_vlan_type(et)) {
                if (++tags > MAX_VLAN_TAGS) return ParseStatus::Unsupported;
                if (len < off + 4) return ParseStatus::Truncated;
                if (!p.has_vlan) {
                    p.has_vlan = true;
                    p.vlan_id = rd16(d + off) & 0x0FFF;
                }
                et = rd16(d + off + 2);
                off += 4;
            }
            if (et < 0x0600) return ParseStatus::Unsupported;  // 802.3 length field, not a type
            return parse_l3(et, d, len, off, p);
        }
        case LINKTYPE_LINUX_SLL: {
            if (len < 16) return ParseStatus::Truncated;
            return parse_l3(rd16(d + 14), d, len, 16, p);
        }
        case LINKTYPE_RAW: {
            if (len < 1) return ParseStatus::Truncated;
            const uint8_t ver = d[0] >> 4;
            if (ver == 4) return parse_l3(ET_IPV4, d, len, 0, p);
            if (ver == 6) return parse_l3(ET_IPV6, d, len, 0, p);
            return ParseStatus::Unsupported;
        }
        default:
            return ParseStatus::Unsupported;
    }
}

}  // namespace dpilite
