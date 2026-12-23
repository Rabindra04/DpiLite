#include "dpilite/flow_table.h"

#include <algorithm>
#include <iterator>

#include "dpilite/dns.h"
#include "dpilite/http.h"
#include "dpilite/tls.h"

namespace dpilite {

const char* to_string(AppProto a) {
    switch (a) {
        case AppProto::Unknown: return "unknown";
        case AppProto::Tls: return "tls";
        case AppProto::Http: return "http";
        case AppProto::Dns: return "dns";
    }
    return "?";
}

FlowTable::FlowTable(FlowTableConfig cfg) : cfg_(cfg) {
    if (cfg_.max_flows == 0) cfg_.max_flows = 1;
}

uint64_t FlowTable::idle_limit(const FlowEntry& e) const {
    if (e.key.proto == PROTO_TCP) return e.closing() ? cfg_.closing_idle_ns : cfg_.tcp_idle_ns;
    if (e.key.proto == PROTO_UDP) return cfg_.udp_idle_ns;
    return cfg_.other_idle_ns;
}

void FlowTable::remove(Node it) {
    if (on_remove_) on_remove_(*it);
    index_.erase(it->key);
    flows_.erase(it);
}

void FlowTable::classify(FlowEntry& e, const ParsedPacket& p, const uint8_t* payload) {
    if (p.is_tcp()) {
        std::string sni;
        switch (parse_client_hello(payload, p.payload_len, sni)) {
            case TlsStatus::Found:
                e.app = AppProto::Tls;
                e.hostname = std::move(sni);
                ++stats_.tls;
                return;
            case TlsStatus::NoSni:
                e.app = AppProto::Tls;
                ++stats_.tls;
                return;
            case TlsStatus::Incomplete:
                ++stats_.tls_incomplete;
                return;
            default:
                break;  // not TLS: try HTTP
        }
        if (auto host = extract_http_host(payload, p.payload_len)) {
            e.app = AppProto::Http;
            e.hostname = std::move(*host);
            ++stats_.http;
        }
        return;
    }
    if (p.is_udp() && (p.src_port == 53 || p.dst_port == 53)) {
        if (auto name = extract_dns_query_name(payload, p.payload_len)) {
            e.app = AppProto::Dns;
            e.hostname = std::move(*name);
            ++stats_.dns;
        }
    }
}

FlowEntry* FlowTable::observe(const ParsedPacket& p, const uint8_t* frame, uint32_t wire_len,
                              uint64_t ts_ns) {
    if (!p.has_ip) {
        ++stats_.skipped;
        return nullptr;
    }
    const bool has_ports = p.l4_proto == PROTO_TCP || p.l4_proto == PROTO_UDP;
    if (has_ports && !p.has_l4) {
        ++stats_.skipped;
        return nullptr;
    }

    const FlowId id = make_flow_id(p);
    Node node;
    auto found = index_.find(id.key);
    if (found == index_.end()) {
        if (flows_.size() >= cfg_.max_flows) {
            ++stats_.evicted;
            remove(std::prev(flows_.end()));  // least recently used
        }
        flows_.emplace_front();
        node = flows_.begin();
        node->key = id.key;
        node->first_dir = id.dir;
        node->first_seen_ns = ts_ns;
        node->last_seen_ns = ts_ns;
        index_.emplace(id.key, node);
        ++stats_.created;
    } else {
        node = found->second;
        flows_.splice(flows_.begin(), flows_, node);  // mark most recently used; iterators stay valid
    }

    FlowEntry& e = *node;
    e.last_seen_ns = std::max(e.last_seen_ns, ts_ns);  // capture timestamps can be slightly out of order
    const size_t d = static_cast<size_t>(id.dir);
    ++e.packets[d];
    e.bytes[d] += wire_len;

    if (p.is_tcp()) {
        e.saw_syn |= (p.tcp_flags & TCP_SYN) != 0;
        e.saw_fin |= (p.tcp_flags & TCP_FIN) != 0;
        e.saw_rst |= (p.tcp_flags & TCP_RST) != 0;
    }

    if (e.app == AppProto::Unknown && p.payload_len > 0 && e.inspected < cfg_.max_inspect_packets) {
        ++e.inspected;
        classify(e, p, frame + p.payload_offset);
    }
    return &e;
}

size_t FlowTable::expire_idle(uint64_t now_ns) {
    size_t removed = 0;
    for (auto it = flows_.begin(); it != flows_.end();) {
        const uint64_t idle = now_ns > it->last_seen_ns ? now_ns - it->last_seen_ns : 0;
        if (idle > idle_limit(*it)) {
            auto next = std::next(it);
            remove(it);
            it = next;
            ++removed;
            ++stats_.expired;
        } else {
            ++it;
        }
    }
    return removed;
}

void FlowTable::flush() {
    while (!flows_.empty()) remove(flows_.begin());
}

}  // namespace dpilite
