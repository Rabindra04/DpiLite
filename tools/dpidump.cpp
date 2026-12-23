// dpidump: print one line per packet, a parse summary, and (with --flows) a per-flow report.
#include <algorithm>
#include <cstdio>
#include <cstring>
#include <map>
#include <string>
#include <vector>

#include "dpilite/flow_key.h"
#include "dpilite/flow_table.h"
#include "dpilite/packet.h"
#include "dpilite/pcap_reader.h"

using namespace dpilite;

static void usage(const char* prog) {
    std::fprintf(stderr,
                 "usage: %s <capture.pcap> [-q] [--flows]\n"
                 "  -q       do not print one line per packet\n"
                 "  --flows  print every flow with its protocol, host name, and traffic counts\n",
                 prog);
}

static const char* proto_name(uint8_t proto) {
    switch (proto) {
        case PROTO_TCP: return "tcp";
        case PROTO_UDP: return "udp";
        case PROTO_ICMP: return "icmp";
        case PROTO_ICMPV6: return "icmp6";
        default: return "ip";
    }
}

static std::string endpoint(const IpAddr& ip, uint16_t port) {
    return ip.v6 ? "[" + ip.str() + "]:" + std::to_string(port) : ip.str() + ":" + std::to_string(port);
}

static void print_flow(const FlowEntry& f) {
    const bool lo_first = f.first_dir == Direction::Forward;  // the initiator is the lo endpoint
    const std::string init = lo_first ? endpoint(f.key.lo_ip, f.key.lo_port) : endpoint(f.key.hi_ip, f.key.hi_port);
    const std::string resp = lo_first ? endpoint(f.key.hi_ip, f.key.hi_port) : endpoint(f.key.lo_ip, f.key.lo_port);
    const size_t out = lo_first ? 0 : 1;  // index of initiator -> responder traffic
    const size_t in = 1 - out;
    std::printf("%-5s %s -> %s  %-7s %-30s pkts %llu/%llu  bytes %llu/%llu  %.3fs%s\n",
                proto_name(f.key.proto), init.c_str(), resp.c_str(), to_string(f.app),
                f.hostname.empty() ? "-" : f.hostname.c_str(),
                static_cast<unsigned long long>(f.packets[out]), static_cast<unsigned long long>(f.packets[in]),
                static_cast<unsigned long long>(f.bytes[out]), static_cast<unsigned long long>(f.bytes[in]),
                static_cast<double>(f.last_seen_ns - f.first_seen_ns) / 1e9,
                f.saw_rst ? "  [rst]" : (f.saw_fin ? "  [fin]" : ""));
}

int main(int argc, char** argv) {
    if (argc < 2) {
        usage(argv[0]);
        return 2;
    }
    bool quiet = false, show_flows = false;
    for (int i = 2; i < argc; ++i) {
        if (std::strcmp(argv[i], "-q") == 0) quiet = true;
        else if (std::strcmp(argv[i], "--flows") == 0) show_flows = true;
        else {
            usage(argv[0]);
            return 2;
        }
    }

    PcapReader reader;
    if (!reader.open(argv[1])) {
        std::fprintf(stderr, "error: %s\n", reader.error().c_str());
        return 1;
    }

    FlowTable table;
    std::vector<FlowEntry> finished;  // flows as they leave the table
    table.set_on_remove([&finished](const FlowEntry& e) { finished.push_back(e); });

    std::map<std::string, uint64_t> status_counts;
    uint64_t n = 0, v4 = 0, v6 = 0, tcp = 0, udp = 0;
    PcapPacket pkt;
    ParsedPacket p;

    while (reader.next(pkt)) {
        ++n;
        const ParseStatus st = parse_packet(pkt.data.data(), pkt.data.size(), reader.linktype(), p);
        ++status_counts[to_string(st)];
        if (st != ParseStatus::Ok || !p.has_ip) continue;

        (p.src.v6 ? v6 : v4)++;
        if (p.is_tcp()) ++tcp;
        if (p.is_udp()) ++udp;

        table.observe(p, pkt.data.data(), pkt.orig_len, pkt.ts_ns);
        if (n % 1024 == 0) table.expire_idle(pkt.ts_ns);

        if (!quiet) {
            std::printf("#%llu %s:%u -> %s:%u proto=%u%s payload=%zu%s\n",
                        static_cast<unsigned long long>(n), p.src.str().c_str(), p.src_port,
                        p.dst.str().c_str(), p.dst_port, p.l4_proto,
                        p.has_vlan ? " vlan" : "", p.payload_len, p.is_fragment ? " frag" : "");
        }
    }

    if (!reader.error().empty()) std::fprintf(stderr, "warning: %s\n", reader.error().c_str());

    std::printf("\npackets=%llu ipv4=%llu ipv6=%llu tcp=%llu udp=%llu\n",
                static_cast<unsigned long long>(n), static_cast<unsigned long long>(v4),
                static_cast<unsigned long long>(v6), static_cast<unsigned long long>(tcp),
                static_cast<unsigned long long>(udp));
    for (const auto& kv : status_counts)
        std::printf("  parse %-12s %llu\n", kv.first.c_str(), static_cast<unsigned long long>(kv.second));

    table.flush();  // every remaining flow goes through the same callback
    const FlowTableStats& s = table.stats();
    std::printf("\nflows=%llu  tls=%llu http=%llu dns=%llu  unclassified=%llu  tls_incomplete=%llu\n",
                static_cast<unsigned long long>(s.created), static_cast<unsigned long long>(s.tls),
                static_cast<unsigned long long>(s.http), static_cast<unsigned long long>(s.dns),
                static_cast<unsigned long long>(s.created - s.tls - s.http - s.dns),
                static_cast<unsigned long long>(s.tls_incomplete));

    if (show_flows) {
        std::sort(finished.begin(), finished.end(),
                  [](const FlowEntry& a, const FlowEntry& b) { return a.first_seen_ns < b.first_seen_ns; });
        std::printf("\n");
        for (const FlowEntry& f : finished) print_flow(f);
    }
    return 0;
}
