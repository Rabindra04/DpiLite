#include "dpilite/pcap_reader.h"

#include "dpilite/endian.h"

namespace dpilite {

namespace {
// Hard cap so a corrupt length field can't make us allocate gigabytes.
constexpr uint32_t kMaxRecordLen = 262144;
}  // namespace

uint32_t PcapReader::rd32f(const uint8_t* p) const {
    return le_ ? rd32le(p) : rd32(p);
}

bool PcapReader::open(const std::string& path) {
    close();
    error_.clear();
    f_.open(path, std::ios::binary);
    if (!f_) {
        error_ = "cannot open file: " + path;
        return false;
    }

    uint8_t h[24];
    f_.read(reinterpret_cast<char*>(h), sizeof(h));
    if (f_.gcount() != static_cast<std::streamsize>(sizeof(h))) {
        error_ = "file too short for a pcap global header";
        return false;
    }

    // Read the magic as little-endian, then decide how the *file* was written.
    switch (rd32le(h)) {
        case 0xa1b2c3d4: le_ = true;  nano_ = false; break;
        case 0xa1b23c4d: le_ = true;  nano_ = true;  break;
        case 0xd4c3b2a1: le_ = false; nano_ = false; break;
        case 0x4d3cb2a1: le_ = false; nano_ = true;  break;
        case 0x0a0d0d0a:
            error_ = "pcapng is not supported; convert with: editcap -F pcap in.pcapng out.pcap";
            return false;
        default:
            error_ = "not a pcap file (bad magic number)";
            return false;
    }

    snaplen_ = rd32f(h + 16);
    linktype_ = rd32f(h + 20) & 0x0fffffff;
    return true;
}

void PcapReader::close() {
    if (f_.is_open()) f_.close();
    f_.clear();
}

bool PcapReader::next(PcapPacket& pkt) {
    if (!f_.is_open()) return false;

    uint8_t h[16];
    f_.read(reinterpret_cast<char*>(h), sizeof(h));
    const std::streamsize got = f_.gcount();
    if (got == 0) return false;  // clean EOF
    if (got != static_cast<std::streamsize>(sizeof(h))) {
        error_ = "truncated packet record header";
        return false;
    }

    const uint32_t sec = rd32f(h);
    const uint32_t frac = rd32f(h + 4);
    const uint32_t incl = rd32f(h + 8);
    const uint32_t orig = rd32f(h + 12);

    if (incl > kMaxRecordLen) {
        error_ = "packet record length is implausibly large (corrupt file?)";
        return false;
    }

    pkt.data.resize(incl);
    if (incl > 0) {
        f_.read(reinterpret_cast<char*>(pkt.data.data()), incl);
        if (f_.gcount() != static_cast<std::streamsize>(incl)) {
            error_ = "truncated packet data";
            return false;
        }
    }

    pkt.orig_len = orig;
    pkt.ts_ns = static_cast<uint64_t>(sec) * 1000000000ULL +
                static_cast<uint64_t>(frac) * (nano_ ? 1ULL : 1000ULL);
    return true;
}

}  // namespace dpilite
