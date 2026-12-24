#include "dpilite/dns.h"
#include "dpilite/reader.h"
namespace dpilite {
// Returns the name from the first question of a DNS message (RFC 1035, section 4), or nullopt
// if the message is truncated or invalid. Works for queries and responses, since a response
// repeats the question.
//
// A name is a series of labels (length byte + bytes), ended by a zero byte or by a compression
// pointer (two bytes, top bits 11, remaining 14 bits = offset from the start of the message).
std::optional<std::string> extract_dns_query_name(const uint8_t* data, size_t len) {
    constexpr int kMaxJumps = 8;      // more pointers than this is a loop or an attack
    constexpr size_t kMaxName = 253;  // longest legal dotted name

    // Header: ID(2) FLAGS(2) QDCOUNT(2) ANCOUNT(2) NSCOUNT(2) ARCOUNT(2)
    Reader r(data, len);
    r.skip(4);
    const uint16_t qdcount = r.u16();
    r.skip(6);
    if (!r.ok() || qdcount == 0) return std::nullopt;

    std::string name;
    size_t resume = 0;  // where the question continues after the first pointer
    bool jumped = false;
    int jumps = 0;

    for (;;) {
        const uint8_t lead = r.u8();
        if (!r.ok()) return std::nullopt;  // ran off the end
        if (lead == 0) break;              // end of name

        const uint8_t kind = lead & 0xC0;
        if (kind == 0xC0) {
            // Compression pointer: 14-bit offset from the start of the message.
            const uint8_t low = r.u8();
            if (!r.ok() || ++jumps > kMaxJumps) return std::nullopt;
            if (!jumped) {
                resume = r.pos();  // the question's own bytes continue after these 2 bytes
                jumped = true;
            }
            if (!r.seek((static_cast<size_t>(lead & 0x3F) << 8) | low)) return std::nullopt;
            continue;
        }
        if (kind != 0) return std::nullopt;  // 01 and 10 are reserved

        // Ordinary label of `lead` bytes (1..63).
        if (!name.empty()) name += '.';
        for (uint8_t i = 0; i < lead; ++i) {
            uint8_t c = r.u8();
            if (!r.ok()) return std::nullopt;
            if (c < 0x21 || c > 0x7e || c == '.') return std::nullopt;  // printable, no spaces or dots
            if (c >= 'A' && c <= 'Z') c = static_cast<uint8_t>(c + ('a' - 'A'));
            name += static_cast<char>(c);
        }
        if (name.size() > kMaxName) return std::nullopt;
    }

    if (name.empty()) return std::nullopt;  // the root name "." is not a query we care about

    // QTYPE(2) QCLASS(2) follow the name in the question, after the pointer if there was one.
    if (jumped && !r.seek(resume)) return std::nullopt;
    if (!r.skip(4)) return std::nullopt;
    return name;
}
}  // namespace dpilite