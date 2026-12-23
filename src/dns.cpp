#include "dpilite/dns.h"

#include "dpilite/reader.h"

namespace dpilite {

// ============================================================================================
// YOUR TASK: implement extract_dns_query_name().
//
// Test it with:   ./build/dpilite_dns_tests        (all of them must pass)
// And under ASan: cmake -S . -B build-san -DCMAKE_BUILD_TYPE=Debug -DDPILITE_SANITIZE=ON
//                 cmake --build build-san && ./build-san/dpilite_dns_tests
//
// WHAT A DNS MESSAGE LOOKS LIKE (RFC 1035, section 4)
//   Header, 12 bytes:  ID(2) FLAGS(2) QDCOUNT(2) ANCOUNT(2) NSCOUNT(2) ARCOUNT(2)
//   Then QDCOUNT questions:  NAME  QTYPE(2)  QCLASS(2)
//   Responses repeat the question, so the same function works for queries and responses.
//
// HOW A NAME IS ENCODED
//   A sequence of labels, each:  length byte, then that many bytes.  Ends with a zero byte.
//     www.example.com  ->  03 'w' 'w' 'w'  07 'e' 'x' 'a' 'm' 'p' 'l' 'e'  03 'c' 'o' 'm'  00
//   The top two bits of a length byte mean:
//     00xxxxxx  ordinary label, length 0..63
//     11xxxxxx  COMPRESSION POINTER: this byte and the next form a 14-bit offset from the
//               START OF THE DNS MESSAGE; the rest of the name continues there. A pointer ends
//               the name (there is no zero byte after it).
//     01 / 10   reserved: treat the message as invalid.
//
// RULES THE TESTS EXPECT
//   1. Return the first question's name: lower-case, labels joined with '.', no trailing dot.
//   2. Return nullopt if QDCOUNT is 0, if the name is the root (empty), or if QTYPE/QCLASS
//      (the 4 bytes after the name) are not fully present.
//   3. Return nullopt if the buffer ends anywhere in the middle of the header or the name.
//   4. Pointers may point anywhere inside the message. Follow at most 8 of them, otherwise
//      return nullopt. (A pointer to itself must not hang or crash.)
//      After the FIRST pointer, the question's own bytes continue right after the 2 pointer
//      bytes, so remember where to resume.
//   5. The dotted name may be at most 253 characters, otherwise nullopt.
//   6. Each label byte must be 0x21..0x7E and not '.', otherwise nullopt. (Underscore is fine,
//      e.g. "_dmarc.example.com".)
//
// HINTS
//   - dpilite/reader.h has a bounds-checked cursor: u8(), u16(), skip(), seek(), ok().
//     Read the header with it and check ok() once.
//   - Keep two positions: where you are reading now, and where to resume after the first pointer.
//   - Write the loop so that every iteration either consumes a label or follows a pointer, and
//     both are bounded. That is what rules out infinite loops.
//   - Run the garbage test under ASan before you trust it.
// ============================================================================================
std::optional<std::string> extract_dns_query_name(const uint8_t* data, size_t len) {
    (void)data;
    (void)len;
    // TODO(you): replace this with a real implementation.
    return std::nullopt;
}

}  // namespace dpilite
