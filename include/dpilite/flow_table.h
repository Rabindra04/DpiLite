#pragma once
#include <cstddef>
#include <cstdint>
#include <functional>
#include <list>
#include <string>
#include <unordered_map>

#include "dpilite/flow_key.h"
#include "dpilite/packet.h"

namespace dpilite {

enum class AppProto : uint8_t { Unknown, Tls, Http, Dns };
const char* to_string(AppProto a);

struct FlowEntry {
    FlowKey key;
    Direction first_dir = Direction::Forward;  // direction of the first packet = who started the flow
    uint64_t first_seen_ns = 0;
    uint64_t last_seen_ns = 0;
    uint64_t packets[2] = {0, 0};  // indexed by static_cast<size_t>(Direction)
    uint64_t bytes[2] = {0, 0};    // wire bytes, same indexing
    bool saw_syn = false, saw_fin = false, saw_rst = false;
    uint32_t inspected = 0;        // payload-bearing packets examined so far
    AppProto app = AppProto::Unknown;
    std::string hostname;          // TLS SNI, HTTP Host, or DNS query name; empty if unknown

    bool closing() const { return saw_fin || saw_rst; }
};

struct FlowTableConfig {
    size_t max_flows = 65536;                  // beyond this, the least recently used flow is evicted
    uint64_t tcp_idle_ns = 120ULL * 1000000000;
    uint64_t udp_idle_ns = 30ULL * 1000000000;
    uint64_t other_idle_ns = 30ULL * 1000000000;
    uint64_t closing_idle_ns = 10ULL * 1000000000;  // TCP flows that have seen FIN or RST
    uint32_t max_inspect_packets = 6;          // stop trying to classify after this many payload packets
};

struct FlowTableStats {
    uint64_t created = 0;
    uint64_t expired = 0;           // removed by expire_idle()
    uint64_t evicted = 0;           // removed because the table was full
    uint64_t skipped = 0;           // packets that could not be assigned to a flow
    uint64_t tls = 0, http = 0, dns = 0;  // flows classified, by protocol
    uint64_t tls_incomplete = 0;    // ClientHello did not fit in the packet (needs Phase 3 reassembly)
};

// Tracks bidirectional flows and classifies them from their first payload packets.
// Not thread-safe: Phase 4 gives each worker thread its own table.
//
// Layout: flows live in a std::list ordered most-recently-used first, and a hash map points at
// list nodes. Touching a flow is an O(1) splice to the front, eviction is O(1) from the back,
// and references to entries stay valid until that entry is removed.
class FlowTable {
public:
    explicit FlowTable(FlowTableConfig cfg = {});

    // Called with each flow just before it is removed (expiry, eviction, or flush).
    void set_on_remove(std::function<void(const FlowEntry&)> cb) { on_remove_ = std::move(cb); }

    // Records one packet. `frame` must be the same buffer that was given to parse_packet()
    // (the parsed payload offsets index into it). `wire_len` is the packet's length on the wire.
    // Returns the flow it belongs to, or nullptr if it cannot be assigned to one (not IP, or a
    // TCP/UDP packet without a transport header such as a non-first fragment).
    // The reference stays valid until that flow is removed.
    FlowEntry* observe(const ParsedPacket& p, const uint8_t* frame, uint32_t wire_len, uint64_t ts_ns);

    // Removes flows idle for longer than their timeout as of `now_ns`. Returns how many.
    // O(n): call it periodically (for example once per second of capture time), not per packet.
    size_t expire_idle(uint64_t now_ns);

    // Removes every flow (calling the callback for each).
    void flush();

    size_t size() const { return flows_.size(); }
    const FlowTableStats& stats() const { return stats_; }
    const std::list<FlowEntry>& flows() const { return flows_; }  // most recently active first

private:
    using Node = std::list<FlowEntry>::iterator;

    uint64_t idle_limit(const FlowEntry& e) const;
    void classify(FlowEntry& e, const ParsedPacket& p, const uint8_t* payload);
    void remove(Node it);

    FlowTableConfig cfg_;
    FlowTableStats stats_;
    std::list<FlowEntry> flows_;
    std::unordered_map<FlowKey, Node, FlowKeyHash> index_;
    std::function<void(const FlowEntry&)> on_remove_;
};

}  // namespace dpilite
