#pragma once
#include <cstddef>
#include <cstdint>
#include <string>

namespace dpilite {

// Result of looking for a TLS ClientHello (and its SNI) at the start of a TCP payload.
// The distinction between the statuses matters: Phase 3 (TCP reassembly) keeps buffering
// only while the answer is Incomplete.
enum class TlsStatus : uint8_t {
    Found,           // ClientHello parsed and it carries a host_name SNI
    NoSni,           // ClientHello parsed, but it has no server_name extension
    Incomplete,      // looks like the start of a ClientHello but more bytes are needed
    NotClientHello,  // not a TLS handshake record, or not a ClientHello
    Malformed,       // a complete record whose inner lengths contradict each other
};

const char* to_string(TlsStatus s);

// Parses a ClientHello from `data` (the first bytes of a TCP payload).
// On Found, `sni_out` holds the lower-cased host name; otherwise it is cleared.
//
// Never reads outside [data, data+len). Limitation: a handshake message split across several
// TLS records is reported as Malformed (real clients almost never do this for a ClientHello).
TlsStatus parse_client_hello(const uint8_t* data, size_t len, std::string& sni_out);

}  // namespace dpilite
