#pragma once
// Builds synthetic TLS ClientHello records for the tests.
#include "test_helpers.h"

inline Bytes sni_ext(const std::vector<std::pair<uint8_t, std::string>>& names) {
    Bytes list;
    for (const auto& n : names) {
        put8(list, n.first);
        put16(list, static_cast<uint16_t>(n.second.size()));
        append(list, bytes_of(n.second));
    }
    Bytes body;
    put16(body, static_cast<uint16_t>(list.size()));
    append(body, list);
    Bytes ext;
    put16(ext, 0);  // extension type server_name
    put16(ext, static_cast<uint16_t>(body.size()));
    append(ext, body);
    return ext;
}

inline Bytes other_ext(uint16_t type, size_t len) {
    Bytes e;
    put16(e, type);
    put16(e, static_cast<uint16_t>(len));
    e.resize(e.size() + len, 0x11);
    return e;
}

// 32-byte session id, so the cipher-suite length field sits at offset 76 of the record.
inline Bytes client_hello(const Bytes* extensions) {
    Bytes body;
    put16(body, 0x0303);
    body.resize(body.size() + 32, 0x42);  // random
    put8(body, 32);
    body.resize(body.size() + 32, 0x07);  // session id
    put16(body, 4);
    put16(body, 0x1301);
    put16(body, 0x1302);
    put8(body, 1);
    put8(body, 0);  // compression: null
    if (extensions) {
        put16(body, static_cast<uint16_t>(extensions->size()));
        append(body, *extensions);
    }
    Bytes hs;
    put8(hs, 1);  // ClientHello
    put8(hs, 0);
    put16(hs, static_cast<uint16_t>(body.size()));
    append(hs, body);
    Bytes rec;
    put8(rec, 0x16);
    put16(rec, 0x0301);
    put16(rec, static_cast<uint16_t>(hs.size()));
    append(rec, hs);
    return rec;
}

inline Bytes hello_with_sni(const std::string& name) {
    Bytes ext = sni_ext({{0, name}});
    return client_hello(&ext);
}
