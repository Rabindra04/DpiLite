// dpidump: print one line per packet and a parse-status summary.
#include <cstdio>
#include <map>
#include <string>

#include "dpilite/flow_key.h"
#include "dpilite/packet.h"
#include "dpilite/pcap_reader.h"

using namespace dpilite;

int main(int argc, char** argv) {
    if (argc < 2) {
        std::fprintf(stderr, "usage: %s <capture.pcap> [-q]\n", argv[0]);
        return 2;
    }
    const bool quiet = argc > 2 && std::string(argv[2]) == "-q";

    PcapReader reader;
    if (!reader.open(argv[1])) {
        std::fprintf(stderr, "error: %s\n", reader.error().c_str());
        return 1;
    }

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
    return 0;
}
