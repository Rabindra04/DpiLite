// Dependency-free test runner. Add a TEST(...) and it is picked up automatically.
#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <functional>
#include <set>
#include <string>
#include <utility>
#include <vector>

#include "dpilite/endian.h"
#include "dpilite/flow_key.h"
#include "dpilite/packet.h"
#include "dpilite/pcap_reader.h"

using namespace dpilite;
using Bytes = std::vector<uint8_t>;

// ---------------------------------------------------------------- mini framework
struct TestCase { const char* name; std::function<void()> fn; };
static std::vector<TestCase>& registry() { static std::vector<TestCase> r; return r; }
static int g_failures = 0;
struct Registrar { Registrar(const char* n, std::function<void()> f) { registry().push_back({n, std::move(f)}); } };

#define TEST(name) \
    static void name(); \
    static Registrar reg_##name(#name, name); \
    static void name()

#define CHECK(cond) \
    do { if (!(cond)) { std::printf("    FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond); ++g_failures; } } while (0)

// ---------------------------------------------------------------- packet builders
static void put8(Bytes& b, uint8_t v) { b.push_back(v); }
static void put16(Bytes& b, uint16_t v) { b.push_back(static_cast<uint8_t>(v >> 8)); b.push_back(static_cast<uint8_t>(v & 0xff)); }
static void put32(Bytes& b, uint32_t v) { put16(b, static_cast<uint16_t>(v >> 16)); put16(b, static_cast<uint16_t>(v & 0xffff)); }
static void append(Bytes& b, const Bytes& o) { b.insert(b.end(), o.begin(), o.end()); }

static Bytes payload_of(size_t n) {
    Bytes p(n);
    for (size_t i = 0; i < n; ++i) p[i] = static_cast<uint8_t>('a' + i % 26);
    return p;
}

static Bytes tcp_seg(uint16_t sp, uint16_t dp, uint8_t flags, const Bytes& payload) {
    Bytes b;
    put16(b, sp); put16(b, dp); put32(b, 1000); put32(b, 2000);
    put8(b, 5 << 4); put8(b, flags); put16(b, 65535); put16(b, 0); put16(b, 0);
    append(b, payload);
    return b;
}

static Bytes udp_dgram(uint16_t sp, uint16_t dp, const Bytes& payload) {
    Bytes b;
    put16(b, sp); put16(b, dp); put16(b, static_cast<uint16_t>(8 + payload.size())); put16(b, 0);
    append(b, payload);
    return b;
}

static Bytes ipv4(uint32_t src, uint32_t dst, uint8_t proto, const Bytes& l4, uint16_t frag = 0) {
    Bytes b;
    put8(b, 0x45); put8(b, 0); put16(b, static_cast<uint16_t>(20 + l4.size()));
    put16(b, 1); put16(b, frag); put8(b, 64); put8(b, proto); put16(b, 0);
    put32(b, src); put32(b, dst);
    append(b, l4);
    return b;
}

static Bytes ipv6(const Bytes& src, const Bytes& dst, uint8_t next, const Bytes& rest) {
    Bytes b;
    put32(b, 0x60000000); put16(b, static_cast<uint16_t>(rest.size())); put8(b, next); put8(b, 64);
    append(b, src);
    append(b, dst);
    append(b, rest);
    return b;
}

// Ethernet frame; `tags` are (TPID, VLAN id) pairs, outermost first.
static Bytes eth(uint16_t ethertype, const Bytes& l3,
                 const std::vector<std::pair<uint16_t, uint16_t>>& tags = {}) {
    Bytes b(12, 0xaa);
    for (const auto& t : tags) { put16(b, t.first); put16(b, t.second); }
    put16(b, ethertype);
    append(b, l3);
    return b;
}

static Bytes v6addr(uint16_t last) {
    Bytes a = {0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0};
    a[14] = static_cast<uint8_t>(last >> 8);
    a[15] = static_cast<uint8_t>(last & 0xff);
    return a;
}

static const uint32_t IP_A = (192u << 24) | (168u << 16) | (1u << 8) | 100u;
static const uint32_t IP_B = (93u << 24) | (184u << 16) | (216u << 8) | 34u;

static ParseStatus parse_eth(const Bytes& f, ParsedPacket& p) {
    return parse_packet(f.data(), f.size(), LINKTYPE_ETHERNET, p);
}

// ---------------------------------------------------------------- parser tests
TEST(parses_ipv4_tcp) {
    Bytes frame = eth(0x0800, ipv4(IP_A, IP_B, 6, tcp_seg(54321, 443, TCP_SYN | TCP_ACK, payload_of(10))));
    ParsedPacket p;
    CHECK(parse_eth(frame, p) == ParseStatus::Ok);
    CHECK(p.has_ip && !p.src.v6);
    CHECK(p.src.str() == "192.168.1.100");
    CHECK(p.dst.str() == "93.184.216.34");
    CHECK(p.is_tcp());
    CHECK(p.src_port == 54321 && p.dst_port == 443);
    CHECK(p.tcp_flags == (TCP_SYN | TCP_ACK));
    CHECK(p.tcp_seq == 1000 && p.tcp_ack == 2000);
    CHECK(p.payload_len == 10);
    CHECK(frame[p.payload_offset] == 'a');
    CHECK(p.ttl == 64);
}

TEST(parses_ipv4_udp) {
    Bytes frame = eth(0x0800, ipv4(IP_A, IP_B, 17, udp_dgram(5353, 53, payload_of(20))));
    ParsedPacket p;
    CHECK(parse_eth(frame, p) == ParseStatus::Ok);
    CHECK(p.is_udp() && p.dst_port == 53 && p.payload_len == 20);
}

TEST(parses_single_and_double_vlan) {
    Bytes l3 = ipv4(IP_A, IP_B, 6, tcp_seg(1, 2, TCP_ACK, {}));
    ParsedPacket p;
    CHECK(parse_eth(eth(0x0800, l3, {{0x8100, 42}}), p) == ParseStatus::Ok);
    CHECK(p.has_vlan && p.vlan_id == 42 && p.is_tcp());

    CHECK(parse_eth(eth(0x0800, l3, {{0x88A8, 100}, {0x8100, 200}}), p) == ParseStatus::Ok);
    CHECK(p.has_vlan && p.vlan_id == 100 && p.is_tcp());

    // Three tags is more than we accept.
    CHECK(parse_eth(eth(0x0800, l3, {{0x88A8, 1}, {0x8100, 2}, {0x8100, 3}}), p) == ParseStatus::Unsupported);
}

TEST(trims_ethernet_padding) {
    // Tiny TCP segment with 0 payload, padded to the 60-byte Ethernet minimum.
    Bytes frame = eth(0x0800, ipv4(IP_A, IP_B, 6, tcp_seg(1, 2, TCP_ACK, {})));
    frame.resize(60, 0x00);
    ParsedPacket p;
    CHECK(parse_eth(frame, p) == ParseStatus::Ok);
    CHECK(p.payload_len == 0);  // padding must not be reported as payload
}

TEST(parses_ipv6_tcp) {
    Bytes l3 = ipv6(v6addr(1), v6addr(2), 6, tcp_seg(40000, 443, TCP_PSH | TCP_ACK, payload_of(7)));
    ParsedPacket p;
    CHECK(parse_eth(eth(0x86DD, l3), p) == ParseStatus::Ok);
    CHECK(p.has_ip && p.src.v6 && p.is_tcp());
    CHECK(p.src.str() == "2001:db8::1");
    CHECK(p.dst.str() == "2001:db8::2");
    CHECK(p.dst_port == 443 && p.payload_len == 7);
}

TEST(walks_ipv6_extension_headers) {
    // hop-by-hop (8 bytes) -> destination options (16 bytes) -> TCP
    Bytes rest;
    put8(rest, 60); put8(rest, 0); rest.insert(rest.end(), 6, 0);           // HbH, next = dest opts
    put8(rest, 6);  put8(rest, 1); rest.insert(rest.end(), 14, 0);          // dest opts (16 B), next = TCP
    append(rest, tcp_seg(1234, 443, TCP_ACK, payload_of(5)));
    Bytes l3 = ipv6(v6addr(1), v6addr(2), 0, rest);
    ParsedPacket p;
    CHECK(parse_eth(eth(0x86DD, l3), p) == ParseStatus::Ok);
    CHECK(p.is_tcp() && p.dst_port == 443 && p.payload_len == 5);
}

TEST(ipv6_non_first_fragment_has_no_l4) {
    Bytes rest;
    put8(rest, 6); put8(rest, 0); put16(rest, (185 << 3) | 0); put32(rest, 77);  // frag header, offset != 0
    append(rest, payload_of(30));
    Bytes l3 = ipv6(v6addr(1), v6addr(2), 44, rest);
    ParsedPacket p;
    CHECK(parse_eth(eth(0x86DD, l3), p) == ParseStatus::Ok);
    CHECK(p.is_fragment && !p.has_l4 && p.l4_proto == 6);
}

TEST(ipv4_non_first_fragment_has_no_l4) {
    Bytes l3 = ipv4(IP_A, IP_B, 6, payload_of(40), 0x00B9 /* offset 185 */);
    ParsedPacket p;
    CHECK(parse_eth(eth(0x0800, l3), p) == ParseStatus::Ok);
    CHECK(p.is_fragment && !p.has_l4);
}

TEST(rejects_bad_headers) {
    ParsedPacket p;
    Bytes bad_ihl = eth(0x0800, ipv4(IP_A, IP_B, 6, tcp_seg(1, 2, 0, {})));
    bad_ihl[14] = 0x43;  // IHL = 3 words (12 bytes) < minimum
    CHECK(parse_eth(bad_ihl, p) == ParseStatus::Malformed);

    Bytes bad_off = eth(0x0800, ipv4(IP_A, IP_B, 6, tcp_seg(1, 2, 0, {})));
    bad_off[14 + 20 + 12] = 0x30;  // TCP data offset = 3 words < 5
    CHECK(parse_eth(bad_off, p) == ParseStatus::Malformed);

    CHECK(parse_eth(eth(0x0806, Bytes(28, 0)), p) == ParseStatus::Unsupported);  // ARP
    CHECK(parse_eth(Bytes(5, 0), p) == ParseStatus::Truncated);
}

TEST(parses_linux_sll_and_raw_ip) {
    Bytes l3 = ipv4(IP_A, IP_B, 17, udp_dgram(1, 2, payload_of(3)));
    Bytes sll(14, 0);
    put16(sll, 0x0800);
    append(sll, l3);
    ParsedPacket p;
    CHECK(parse_packet(sll.data(), sll.size(), LINKTYPE_LINUX_SLL, p) == ParseStatus::Ok && p.is_udp());
    CHECK(parse_packet(l3.data(), l3.size(), LINKTYPE_RAW, p) == ParseStatus::Ok && p.is_udp());
    CHECK(parse_packet(l3.data(), l3.size(), 9999, p) == ParseStatus::Unsupported);
}

// Invariant that must hold for ANY input: no out-of-bounds payload range, and no crash.
static void check_invariants(const Bytes& data, uint32_t linktype) {
    ParsedPacket p;
    ParseStatus st = parse_packet(data.data(), data.size(), linktype, p);
    if (st == ParseStatus::Ok) {
        CHECK(p.payload_offset + p.payload_len <= data.size());
    }
}

TEST(every_truncation_is_safe) {
    std::vector<Bytes> samples = {
        eth(0x0800, ipv4(IP_A, IP_B, 6, tcp_seg(1, 443, TCP_SYN, payload_of(30))), {{0x8100, 7}}),
        eth(0x0800, ipv4(IP_A, IP_B, 17, udp_dgram(5, 53, payload_of(30)))),
        eth(0x86DD, ipv6(v6addr(1), v6addr(2), 6, tcp_seg(1, 443, TCP_ACK, payload_of(30)))),
    };
    for (const auto& s : samples)
        for (size_t n = 0; n <= s.size(); ++n)
            check_invariants(Bytes(s.begin(), s.begin() + static_cast<long>(n)), LINKTYPE_ETHERNET);
}

TEST(random_garbage_is_safe) {
    uint64_t x = 0x243F6A8885A308D3ULL;  // xorshift64: deterministic, no <random> state needed
    auto next = [&x]() { x ^= x << 13; x ^= x >> 7; x ^= x << 17; return x; };
    const uint32_t types[] = {LINKTYPE_ETHERNET, LINKTYPE_RAW, LINKTYPE_LINUX_SLL};
    for (int i = 0; i < 200000; ++i) {
        Bytes d(next() % 160);
        for (auto& b : d) b = static_cast<uint8_t>(next());
        // Bias half the inputs toward plausible headers so deeper code paths get hit.
        if (d.size() > 14 && (i & 1)) { d[12] = (i & 2) ? 0x08 : 0x86; d[13] = (i & 2) ? 0x00 : 0xDD; }
        if (d.size() > 15 && (i & 1) && (i & 2)) d[14] = static_cast<uint8_t>(0x45 + (next() % 3));
        check_invariants(d, types[i % 3]);
    }
}

// ---------------------------------------------------------------- address formatting
TEST(formats_ipv6_addresses) {
    IpAddr a; a.v6 = true;
    CHECK(a.str() == "::");
    a.b[15] = 1;
    CHECK(a.str() == "::1");
    a.b = {0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1};
    CHECK(a.str() == "2001:db8::1");
    // A single zero group must NOT be compressed.
    a.b = {0x20, 0x01, 0x0d, 0xb8, 0, 1, 0, 0x02, 0, 3, 0, 4, 0, 5, 0, 0};
    CHECK(a.str() == "2001:db8:1:2:3:4:5:0");
    a.b = {0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0x02, 0x1a, 0x2b, 0xff, 0xfe, 0x3c, 0x4d, 0x5e};
    CHECK(a.str() == "fe80::21a:2bff:fe3c:4d5e");
}

// ---------------------------------------------------------------- flow key tests
TEST(flow_key_is_bidirectional) {
    ParsedPacket fwd, rev;
    Bytes f1 = eth(0x0800, ipv4(IP_A, IP_B, 6, tcp_seg(54321, 443, TCP_SYN, {})));
    Bytes f2 = eth(0x0800, ipv4(IP_B, IP_A, 6, tcp_seg(443, 54321, TCP_SYN | TCP_ACK, {})));
    CHECK(parse_eth(f1, fwd) == ParseStatus::Ok && parse_eth(f2, rev) == ParseStatus::Ok);
    FlowId a = make_flow_id(fwd), b = make_flow_id(rev);
    CHECK(a.key == b.key);
    CHECK(a.dir != b.dir);
    CHECK(hash_flow_key(a.key) == hash_flow_key(b.key));
}

TEST(flow_key_distinguishes_flows) {
    ParsedPacket p1, p2, p3;
    parse_eth(eth(0x0800, ipv4(IP_A, IP_B, 6, tcp_seg(1000, 443, 0, {}))), p1);
    parse_eth(eth(0x0800, ipv4(IP_A, IP_B, 6, tcp_seg(1001, 443, 0, {}))), p2);
    parse_eth(eth(0x0800, ipv4(IP_A, IP_B, 17, udp_dgram(1000, 443, {}))), p3);
    CHECK(!(make_flow_id(p1).key == make_flow_id(p2).key));
    CHECK(!(make_flow_id(p1).key == make_flow_id(p3).key));
}

TEST(flow_key_works_for_ipv6) {
    ParsedPacket fwd, rev;
    parse_eth(eth(0x86DD, ipv6(v6addr(1), v6addr(2), 6, tcp_seg(5000, 443, 0, {}))), fwd);
    parse_eth(eth(0x86DD, ipv6(v6addr(2), v6addr(1), 6, tcp_seg(443, 5000, 0, {}))), rev);
    CHECK(make_flow_id(fwd).key == make_flow_id(rev).key);
}

// Regression for the classic two-stage bug: choosing the load balancer with `h % n_lb` and the
// worker with `h % n_fp` from the SAME hash leaves some workers permanently idle.
TEST(two_stage_sharding_uses_every_worker) {
    const uint32_t N_LB = 2, N_FP = 2;
    std::set<std::pair<uint32_t, uint32_t>> used;
    uint64_t x = 88172645463325252ULL;
    auto next = [&x]() { x ^= x << 13; x ^= x >> 7; x ^= x << 17; return x; };
    for (int i = 0; i < 20000; ++i) {
        FlowKey k;
        k.lo_ip.b[0] = static_cast<uint8_t>(next()); k.lo_ip.b[3] = static_cast<uint8_t>(next());
        k.hi_ip.b[0] = static_cast<uint8_t>(next()); k.hi_ip.b[3] = static_cast<uint8_t>(next());
        k.lo_port = static_cast<uint16_t>(next()); k.hi_port = 443; k.proto = 6;
        const uint32_t lb = flow_shard(k, N_LB, /*salt=*/1);
        const uint32_t fp = flow_shard(k, N_FP, /*salt=*/2);
        CHECK(lb < N_LB && fp < N_FP);
        used.insert({lb, fp});
    }
    CHECK(used.size() == N_LB * N_FP);  // all 4 (lb, fp) combinations occur
}

TEST(shard_distribution_is_roughly_even) {
    const uint32_t N = 8;
    std::vector<int> counts(N, 0);
    for (uint32_t i = 0; i < 80000; ++i) {
        FlowKey k;
        k.lo_ip.b[0] = static_cast<uint8_t>(i); k.lo_ip.b[1] = static_cast<uint8_t>(i >> 8);
        k.lo_port = static_cast<uint16_t>(i * 7); k.hi_port = 80; k.proto = 6;
        ++counts[flow_shard(k, N)];
    }
    for (int c : counts) CHECK(c > 8000 && c < 12000);  // expected 10000 each, +-20%
}

// ---------------------------------------------------------------- pcap reader tests
static std::string tmp_path(const char* name) {
    return (std::filesystem::temp_directory_path() / (std::string("dpilite_test_") + name)).string();
}

// Writes a pcap with one packet in the requested byte order / timestamp precision.
static void write_pcap(const std::string& path, bool little_endian, bool nano, const Bytes& pkt, uint32_t linktype = 1) {
    Bytes b;
    auto w16 = [&](uint16_t v) { if (little_endian) { b.push_back(v & 0xff); b.push_back(v >> 8); } else put16(b, v); };
    auto w32 = [&](uint32_t v) { if (little_endian) { w16(v & 0xffff); w16(static_cast<uint16_t>(v >> 16)); } else put32(b, v); };
    w32(nano ? 0xa1b23c4d : 0xa1b2c3d4);
    w16(2); w16(4); w32(0); w32(0); w32(65535); w32(linktype);
    w32(1700000000); w32(nano ? 123456789 : 123456);
    w32(static_cast<uint32_t>(pkt.size())); w32(static_cast<uint32_t>(pkt.size()));
    append(b, pkt);
    std::ofstream f(path, std::ios::binary);
    f.write(reinterpret_cast<const char*>(b.data()), static_cast<std::streamsize>(b.size()));
}

TEST(pcap_reader_handles_all_four_variants) {
    Bytes frame = eth(0x0800, ipv4(IP_A, IP_B, 6, tcp_seg(1, 2, 0, payload_of(4))));
    for (int le = 0; le < 2; ++le) {
        for (int nano = 0; nano < 2; ++nano) {
            std::string path = tmp_path("variant.pcap");
            write_pcap(path, le != 0, nano != 0, frame);
            PcapReader r;
            CHECK(r.open(path));
            CHECK(r.linktype() == LINKTYPE_ETHERNET && r.snaplen() == 65535);
            CHECK(r.nanosecond() == (nano != 0));
            PcapPacket pk;
            CHECK(r.next(pk));
            CHECK(pk.data == frame);
            const uint64_t expect = 1700000000ULL * 1000000000ULL + (nano ? 123456789ULL : 123456000ULL);
            CHECK(pk.ts_ns == expect);
            CHECK(!r.next(pk) && r.error().empty());  // clean EOF
        }
    }
}

TEST(pcap_reader_reports_errors) {
    PcapReader r;
    CHECK(!r.open("/nonexistent/path.pcap"));

    std::string bad = tmp_path("bad.pcap");
    { std::ofstream f(bad, std::ios::binary); Bytes junk(100, 0x42); f.write(reinterpret_cast<const char*>(junk.data()), 100); }
    CHECK(!r.open(bad));
    CHECK(r.error().find("magic") != std::string::npos);

    std::string ng = tmp_path("ng.pcapng");
    { std::ofstream f(ng, std::ios::binary); Bytes h = {0x0a, 0x0d, 0x0d, 0x0a}; h.resize(40, 0); f.write(reinterpret_cast<const char*>(h.data()), 40); }
    CHECK(!r.open(ng));
    CHECK(r.error().find("pcapng") != std::string::npos);

    // Record claims more data than the file holds.
    Bytes frame = eth(0x0800, ipv4(IP_A, IP_B, 6, tcp_seg(1, 2, 0, payload_of(50))));
    std::string trunc = tmp_path("trunc.pcap");
    write_pcap(trunc, true, false, frame);
    { std::ifstream in(trunc, std::ios::binary); Bytes all((std::istreambuf_iterator<char>(in)), {});
      all.resize(all.size() - 10);
      std::ofstream out(trunc, std::ios::binary); out.write(reinterpret_cast<const char*>(all.data()), static_cast<std::streamsize>(all.size())); }
    CHECK(r.open(trunc));
    PcapPacket pk;
    CHECK(!r.next(pk));
    CHECK(!r.error().empty());
}

// ---------------------------------------------------------------- runner
int main() {
    int run = 0, failed_tests = 0;
    for (const auto& t : registry()) {
        const int before = g_failures;
        t.fn();
        ++run;
        const bool ok = g_failures == before;
        if (!ok) ++failed_tests;
        std::printf("[%s] %s\n", ok ? " ok " : "FAIL", t.name);
    }
    std::printf("\n%d tests, %d failed\n", run, failed_tests);
    return failed_tests == 0 ? 0 : 1;
}
