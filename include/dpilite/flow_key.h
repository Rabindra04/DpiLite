#pragma once
#include <cstdint>
#include <cstring>

#include "dpilite/packet.h"

namespace dpilite {

// A flow is a *bidirectional* conversation. Both directions of a connection
// must map to the same key, otherwise replies land in a different flow and are
// never classified or blocked. We get that by ordering the two endpoints.
struct FlowKey {
    IpAddr lo_ip, hi_ip;          // endpoint with the smaller (ip, port) first
    uint16_t lo_port = 0, hi_port = 0;
    uint8_t proto = 0;

    bool operator==(const FlowKey& o) const {
        return proto == o.proto && lo_port == o.lo_port && hi_port == o.hi_port &&
               lo_ip == o.lo_ip && hi_ip == o.hi_ip;
    }
};

enum class Direction : uint8_t {
    Forward,  // packet travelled lo -> hi
    Reverse,  // packet travelled hi -> lo
};

struct FlowId {
    FlowKey key;
    Direction dir = Direction::Forward;
};

inline FlowId make_flow_id(const ParsedPacket& p) {
    FlowId id;
    id.key.proto = p.l4_proto;
    const bool src_is_lo =
        (p.src < p.dst) || (p.src == p.dst && p.src_port <= p.dst_port);
    if (src_is_lo) {
        id.key.lo_ip = p.src;  id.key.lo_port = p.src_port;
        id.key.hi_ip = p.dst;  id.key.hi_port = p.dst_port;
        id.dir = Direction::Forward;
    } else {
        id.key.lo_ip = p.dst;  id.key.lo_port = p.dst_port;
        id.key.hi_ip = p.src;  id.key.hi_port = p.src_port;
        id.dir = Direction::Reverse;
    }
    return id;
}

// splitmix64 finalizer: every input bit affects every output bit, so both the
// low bits (hash tables) and high bits (sharding) are usable.
inline uint64_t mix64(uint64_t x) {
    x ^= x >> 30; x *= 0xbf58476d1ce4e5b9ULL;
    x ^= x >> 27; x *= 0x94d049bb133111ebULL;
    x ^= x >> 31;
    return x;
}

inline uint64_t hash_flow_key(const FlowKey& k) {
    uint64_t h = 0x9e3779b97f4a7c15ULL;
    auto add = [&h](uint64_t v) { h = mix64(h ^ v) + 0x9e3779b97f4a7c15ULL; };
    auto add_ip = [&add](const IpAddr& ip) {
        uint64_t a, b;
        std::memcpy(&a, ip.b.data(), 8);
        std::memcpy(&b, ip.b.data() + 8, 8);
        add(a);
        add(b);
        add(ip.v6 ? 1 : 0);
    };
    add_ip(k.lo_ip);
    add_ip(k.hi_ip);
    add((static_cast<uint64_t>(k.lo_port) << 32) | (static_cast<uint64_t>(k.hi_port) << 16) | k.proto);
    return h;
}

struct FlowKeyHash {
    size_t operator()(const FlowKey& k) const noexcept { return static_cast<size_t>(hash_flow_key(k)); }
};

// Picks one of `n` shards. Use a different `salt` for each pipeline stage
// (load balancer vs fast path): reusing one hash with `% n` at both stages makes
// the second choice a function of the first and leaves workers idle.
inline uint32_t flow_shard(const FlowKey& k, uint32_t n, uint64_t salt = 0) {
    const uint64_t h = mix64(hash_flow_key(k) ^ (salt * 0x9e3779b97f4a7c15ULL));
    return static_cast<uint32_t>(((h >> 32) * static_cast<uint64_t>(n)) >> 32);
}

}  // namespace dpilite
