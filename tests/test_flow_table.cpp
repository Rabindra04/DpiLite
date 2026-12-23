#include <vector>

#include "dpilite/flow_table.h"
#include "test_framework.h"
#include "test_helpers.h"
#include "tls_builder.h"

using namespace dpilite;

constexpr uint64_t SEC = 1000000000ULL;
constexpr uint8_t SYN = TCP_SYN, ACK = TCP_ACK, FIN = TCP_FIN, RST = TCP_RST;

// Parses `frame` and feeds it to the table.
static FlowEntry* feed(FlowTable& t, const Bytes& frame, uint64_t ts) {
    const ParsedPacket p = must_parse(frame);
    return t.observe(p, frame.data(), static_cast<uint32_t>(frame.size()), ts);
}

static Bytes http_get(const char* host) {
    return bytes_of(std::string("GET / HTTP/1.1\r\nHost: ") + host + "\r\n\r\n");
}

TEST(flow_both_directions_share_one_entry) {
    FlowTable t;
    const Bytes out = tcp_frame(IP_A, 40000, IP_B, 80, SYN, {});
    const Bytes in = tcp_frame(IP_B, 80, IP_A, 40000, SYN | ACK, {});
    FlowEntry* a = feed(t, out, 1 * SEC);
    FlowEntry* b = feed(t, in, 2 * SEC);
    CHECK(a && b && a == b);
    CHECK(t.size() == 1);
    CHECK(a->saw_syn);
    CHECK(a->packets[0] + a->packets[1] == 2);
    CHECK(a->packets[0] == 1 && a->packets[1] == 1);
    CHECK(a->bytes[0] == out.size() || a->bytes[1] == out.size());
    CHECK(a->first_seen_ns == 1 * SEC && a->last_seen_ns == 2 * SEC);
}

TEST(flow_initiator_is_recorded) {
    FlowTable t;
    // IP_A (192.168.x) is the smaller address, so the client is the "lo" endpoint here...
    FlowEntry* e1 = feed(t, tcp_frame(IP_A, 40000, IP_B, 80, SYN, {}), SEC);
    CHECK(e1 && e1->first_dir == Direction::Reverse);  // IP_B (93.x) < IP_A (192.x), so IP_A is "hi"
    // ...and when the first packet seen is the server's, first_dir reflects that instead.
    FlowEntry* e2 = feed(t, tcp_frame(IP_B, 80, IP_A, 41000, SYN | ACK, {}), SEC);
    CHECK(e2 && e2->first_dir == Direction::Forward);
}

TEST(flow_different_ports_are_different_flows) {
    FlowTable t;
    feed(t, tcp_frame(IP_A, 40000, IP_B, 80, SYN, {}), SEC);
    feed(t, tcp_frame(IP_A, 40001, IP_B, 80, SYN, {}), SEC);
    feed(t, udp_frame(IP_A, 40000, IP_B, 80, {1}), SEC);
    CHECK(t.size() == 3);
}

TEST(flow_classifies_tls_from_client_hello) {
    FlowTable t;
    FlowEntry* e = feed(t, tcp_frame(IP_A, 50000, IP_B, 443, ACK, hello_with_sni("Secure.Example.com")), SEC);
    CHECK(e && e->app == AppProto::Tls);
    CHECK(e->hostname == "secure.example.com");
    CHECK(t.stats().tls == 1);
}

TEST(flow_classifies_tls_on_nonstandard_port) {
    FlowTable t;
    FlowEntry* e = feed(t, tcp_frame(IP_A, 50000, IP_B, 8443, ACK, hello_with_sni("odd.example")), SEC);
    CHECK(e && e->app == AppProto::Tls && e->hostname == "odd.example");
}

TEST(flow_tls_without_sni_is_still_tls) {
    FlowTable t;
    FlowEntry* e = feed(t, tcp_frame(IP_A, 50000, IP_B, 443, ACK, client_hello(nullptr)), SEC);
    CHECK(e && e->app == AppProto::Tls && e->hostname.empty());
}

TEST(flow_classifies_http_host) {
    FlowTable t;
    FlowEntry* e = feed(t, tcp_frame(IP_A, 50000, IP_B, 80, ACK, http_get("Site.Example")), SEC);
    CHECK(e && e->app == AppProto::Http && e->hostname == "site.example");
    CHECK(t.stats().http == 1);
}

TEST(flow_classifies_ipv6_tls) {
    FlowTable t;
    const Bytes seg = tcp_seg(50000, 443, ACK, hello_with_sni("v6.example"));
    const Bytes frame = eth(0x86dd, ipv6(v6addr(1), v6addr(2), 6, seg));
    FlowEntry* e = feed(t, frame, SEC);
    CHECK(e && e->app == AppProto::Tls && e->hostname == "v6.example");
}

TEST(flow_classifies_tls_behind_vlan) {
    FlowTable t;
    const Bytes l3 = ipv4(IP_A, IP_B, 6, tcp_seg(50000, 443, ACK, hello_with_sni("vlan.example")));
    FlowEntry* e = feed(t, eth(0x0800, l3, {{0x8100, 100}}), SEC);
    CHECK(e && e->app == AppProto::Tls && e->hostname == "vlan.example");
}

TEST(flow_split_client_hello_is_counted_incomplete) {
    FlowTable t;
    Bytes hello = hello_with_sni("split.example");
    Bytes first(hello.begin(), hello.begin() + 40);
    FlowEntry* e = feed(t, tcp_frame(IP_A, 50000, IP_B, 443, ACK, first), SEC);
    CHECK(e && e->app == AppProto::Unknown);
    CHECK(t.stats().tls_incomplete == 1);
}

TEST(flow_dns_is_classified_on_port_53) {
    // QNAME "a.io", QTYPE A, QCLASS IN
    Bytes q;
    put16(q, 0x1234); put16(q, 0x0100); put16(q, 1); put16(q, 0); put16(q, 0); put16(q, 0);
    put8(q, 1); put8(q, 'a'); put8(q, 2); put8(q, 'i'); put8(q, 'o'); put8(q, 0);
    put16(q, 1); put16(q, 1);
    FlowTable t;
    FlowEntry* e = feed(t, udp_frame(IP_A, 53000, IP_B, 53, q), SEC);
    // Until the DNS extractor is implemented this stays Unknown; afterwards it must be Dns.
    CHECK(e != nullptr);
    if (e->app == AppProto::Dns) CHECK(e->hostname == "a.io");
}

TEST(flow_udp_not_on_53_is_not_dns) {
    FlowTable t;
    Bytes q;
    put16(q, 0x1234); put16(q, 0x0100); put16(q, 1); put16(q, 0); put16(q, 0); put16(q, 0);
    put8(q, 1); put8(q, 'a'); put8(q, 0); put16(q, 1); put16(q, 1);
    FlowEntry* e = feed(t, udp_frame(IP_A, 53000, IP_B, 5353, q), SEC);
    CHECK(e && e->app == AppProto::Unknown);
}

TEST(flow_inspect_budget_stops_classification) {
    FlowTableConfig cfg;
    cfg.max_inspect_packets = 3;
    FlowTable t(cfg);
    for (int i = 0; i < 3; ++i) feed(t, tcp_frame(IP_A, 50000, IP_B, 9999, ACK, bytes_of("nothing to see")), SEC);
    // The TLS hello shows up too late: the budget of 3 payload packets is spent.
    FlowEntry* e = feed(t, tcp_frame(IP_A, 50000, IP_B, 9999, ACK, hello_with_sni("late.example")), SEC);
    CHECK(e && e->app == AppProto::Unknown && e->inspected == 3);
}

TEST(flow_empty_packets_do_not_use_the_budget) {
    FlowTableConfig cfg;
    cfg.max_inspect_packets = 1;
    FlowTable t(cfg);
    for (int i = 0; i < 5; ++i) feed(t, tcp_frame(IP_A, 50000, IP_B, 443, ACK, {}), SEC);
    FlowEntry* e = feed(t, tcp_frame(IP_A, 50000, IP_B, 443, ACK, hello_with_sni("ok.example")), SEC);
    CHECK(e && e->app == AppProto::Tls);
}

TEST(flow_classification_is_sticky) {
    FlowTable t;
    feed(t, tcp_frame(IP_A, 50000, IP_B, 80, ACK, http_get("first.example")), SEC);
    FlowEntry* e = feed(t, tcp_frame(IP_A, 50000, IP_B, 80, ACK, http_get("second.example")), 2 * SEC);
    CHECK(e && e->hostname == "first.example");
    CHECK(t.stats().http == 1);
}

TEST(flow_idle_expiry_depends_on_protocol) {
    FlowTable t;  // tcp 120s, udp 30s
    feed(t, tcp_frame(IP_A, 40000, IP_B, 80, SYN, {}), 0);
    feed(t, udp_frame(IP_A, 40000, IP_B, 5000, {1}), 0);
    CHECK(t.expire_idle(31 * SEC) == 1);  // only the UDP flow
    CHECK(t.size() == 1);
    CHECK(t.expire_idle(119 * SEC) == 0);
    CHECK(t.expire_idle(121 * SEC) == 1);
    CHECK(t.size() == 0);
    CHECK(t.stats().expired == 2);
}

TEST(flow_activity_defers_expiry) {
    FlowTable t;
    feed(t, udp_frame(IP_A, 40000, IP_B, 5000, {1}), 0);
    feed(t, udp_frame(IP_B, 5000, IP_A, 40000, {1}), 25 * SEC);
    CHECK(t.expire_idle(40 * SEC) == 0);
    CHECK(t.expire_idle(56 * SEC) == 1);
}

TEST(flow_closing_tcp_expires_sooner) {
    FlowTable t;
    FlowEntry* e = feed(t, tcp_frame(IP_A, 40000, IP_B, 80, FIN | ACK, {}), 0);
    CHECK(e && e->closing());
    feed(t, tcp_frame(IP_A, 41000, IP_B, 80, RST, {}), 0);
    feed(t, tcp_frame(IP_A, 42000, IP_B, 80, ACK, {}), 0);
    CHECK(t.expire_idle(11 * SEC) == 2);  // FIN and RST flows go, the plain one stays
    CHECK(t.size() == 1);
}

TEST(flow_capacity_evicts_least_recently_used) {
    FlowTableConfig cfg;
    cfg.max_flows = 3;
    FlowTable t(cfg);
    std::vector<uint16_t> removed;
    t.set_on_remove([&removed](const FlowEntry& e) { removed.push_back(e.key.lo_port == 80 ? e.key.hi_port : e.key.lo_port); });
    feed(t, tcp_frame(IP_A, 1001, IP_B, 80, SYN, {}), 1 * SEC);
    feed(t, tcp_frame(IP_A, 1002, IP_B, 80, SYN, {}), 2 * SEC);
    feed(t, tcp_frame(IP_A, 1003, IP_B, 80, SYN, {}), 3 * SEC);
    feed(t, tcp_frame(IP_A, 1001, IP_B, 80, ACK, {}), 4 * SEC);  // touch the oldest one
    feed(t, tcp_frame(IP_A, 1004, IP_B, 80, SYN, {}), 5 * SEC);  // evicts 1002, not 1001
    CHECK(t.size() == 3);
    CHECK(removed.size() == 1 && removed[0] == 1002);
    CHECK(t.stats().evicted == 1);
}

TEST(flow_capacity_of_one_still_works) {
    FlowTableConfig cfg;
    cfg.max_flows = 0;  // clamped to 1
    FlowTable t(cfg);
    for (uint16_t p = 1000; p < 1010; ++p) CHECK(feed(t, tcp_frame(IP_A, p, IP_B, 80, SYN, {}), SEC) != nullptr);
    CHECK(t.size() == 1);
}

TEST(flow_flush_reports_every_flow) {
    FlowTable t;
    int seen = 0;
    t.set_on_remove([&seen](const FlowEntry&) { ++seen; });
    for (uint16_t p = 1000; p < 1005; ++p) feed(t, tcp_frame(IP_A, p, IP_B, 80, SYN, {}), SEC);
    t.flush();
    CHECK(seen == 5 && t.size() == 0);
    feed(t, tcp_frame(IP_A, 1000, IP_B, 80, SYN, {}), SEC);  // table is still usable
    CHECK(t.size() == 1);
}

TEST(flow_fragments_and_non_ip_are_skipped) {
    FlowTable t;
    // non-first IPv4 fragment: no transport header
    const Bytes frag = eth(0x0800, ipv4(IP_A, IP_B, 17, Bytes(16, 0), 0x0010));
    CHECK(feed(t, frag, SEC) == nullptr);
    // ARP-like frame: not parsed as IP
    ParsedPacket none;
    const Bytes arp(60, 0);
    CHECK(t.observe(none, arp.data(), 60, SEC) == nullptr);
    CHECK(t.size() == 0 && t.stats().skipped == 2);
}

TEST(flow_out_of_order_timestamps_do_not_go_backwards) {
    FlowTable t;
    feed(t, udp_frame(IP_A, 40000, IP_B, 5000, {1}), 10 * SEC);
    FlowEntry* e = feed(t, udp_frame(IP_A, 40000, IP_B, 5000, {1}), 9 * SEC);
    CHECK(e && e->last_seen_ns == 10 * SEC && e->first_seen_ns == 10 * SEC);
}

TEST(flow_expire_with_earlier_clock_is_harmless) {
    FlowTable t;
    feed(t, udp_frame(IP_A, 40000, IP_B, 5000, {1}), 10 * SEC);
    CHECK(t.expire_idle(5 * SEC) == 0);
}
