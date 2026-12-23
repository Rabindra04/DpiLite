#include "dpilite/tls.h"

#include "dpilite/reader.h"

namespace dpilite {

namespace {

constexpr uint8_t kRecordHandshake = 0x16;
constexpr uint8_t kHsClientHello = 0x01;
constexpr uint16_t kExtServerName = 0x0000;
constexpr uint8_t kNameTypeHostName = 0x00;
constexpr size_t kMaxRecordLen = 16384;  // 2^14, the TLS plaintext record limit
constexpr size_t kMaxHostLen = 253;      // DNS name limit

bool is_host_char(uint8_t c) {
    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
           c == '-' || c == '.' || c == '_';
}

// Copies a host name, lower-casing it. Rejects anything that is not a plausible DNS name,
// because the value ends up in logs and rule matching.
bool copy_hostname(const uint8_t* p, size_t n, std::string& out) {
    out.clear();
    if (n == 0 || n > kMaxHostLen) return false;
    out.reserve(n);
    for (size_t i = 0; i < n; ++i) {
        uint8_t c = p[i];
        if (!is_host_char(c)) {
            out.clear();
            return false;
        }
        if (c >= 'A' && c <= 'Z') c = static_cast<uint8_t>(c - 'A' + 'a');
        out.push_back(static_cast<char>(c));
    }
    return true;
}

}  // namespace

const char* to_string(TlsStatus s) {
    switch (s) {
        case TlsStatus::Found: return "found";
        case TlsStatus::NoSni: return "no-sni";
        case TlsStatus::Incomplete: return "incomplete";
        case TlsStatus::NotClientHello: return "not-client-hello";
        case TlsStatus::Malformed: return "malformed";
    }
    return "?";
}

TlsStatus parse_client_hello(const uint8_t* d, size_t len, std::string& sni_out) {
    sni_out.clear();

    // ---- TLS record header: type(1) version(2) length(2). Reject early on the bytes we have.
    if (d == nullptr || len == 0) return TlsStatus::Incomplete;  // nothing to look at yet
    if (d[0] != kRecordHandshake) return TlsStatus::NotClientHello;
    if (len >= 2 && d[1] != 3) return TlsStatus::NotClientHello;  // SSLv3 / TLS 1.x major version
    if (len >= 3 && d[2] > 4) return TlsStatus::NotClientHello;   // minor 0..4 (SSL3 .. TLS1.3)
    if (len < 5) return TlsStatus::Incomplete;

    Reader r(d, len);
    r.skip(3);
    const size_t rec_len = r.u16();
    if (rec_len == 0 || rec_len > kMaxRecordLen) return TlsStatus::NotClientHello;

    // If the record is not fully here yet, anything we fail to read means "need more bytes";
    // if it is fully here, a failed read means the record contradicts itself.
    const bool truncated = rec_len > r.remaining();
    const TlsStatus short_status = truncated ? TlsStatus::Incomplete : TlsStatus::Malformed;
    Reader rec = r.sub(truncated ? r.remaining() : rec_len);

    // ---- Handshake header: type(1) length(3)
    if (rec.remaining() >= 1 && *rec.cursor() != kHsClientHello) return TlsStatus::NotClientHello;
    if (rec.remaining() < 4) return short_status;
    rec.skip(1);
    const size_t hs_len = rec.u24();
    if (hs_len > rec.remaining()) return short_status;
    Reader hs = rec.sub(hs_len);

    // ---- ClientHello body. The whole handshake message is present, so any failure from here
    // on is a malformed message, never a short read.
    hs.skip(2 + 32);  // client_version + random
    hs.skip(hs.u8());  // session_id
    hs.skip(hs.u16());  // cipher_suites
    hs.skip(hs.u8());  // compression_methods
    if (!hs.ok()) return TlsStatus::Malformed;
    if (hs.remaining() == 0) return TlsStatus::NoSni;  // legal before TLS 1.3: no extensions

    Reader exts = hs.sub(hs.u16());
    if (!hs.ok()) return TlsStatus::Malformed;

    while (exts.remaining() > 0) {
        const uint16_t ext_type = exts.u16();
        Reader ext = exts.sub(exts.u16());
        if (!exts.ok()) return TlsStatus::Malformed;
        if (ext_type != kExtServerName) continue;

        // server_name extension: list_length(2) then entries of name_type(1) length(2) name
        Reader list = ext.sub(ext.u16());
        if (!ext.ok()) return TlsStatus::Malformed;
        while (list.remaining() > 0) {
            const uint8_t name_type = list.u8();
            const size_t name_len = list.u16();
            const uint8_t* name = list.cursor();
            list.skip(name_len);
            if (!list.ok()) return TlsStatus::Malformed;
            if (name_type != kNameTypeHostName) continue;
            if (!copy_hostname(name, name_len, sni_out)) return TlsStatus::Malformed;
            return TlsStatus::Found;
        }
    }
    return TlsStatus::NoSni;
}

}  // namespace dpilite
