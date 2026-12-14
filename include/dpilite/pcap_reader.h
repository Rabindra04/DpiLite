#pragma once
#include <cstdint>
#include <fstream>
#include <string>
#include <vector>

namespace dpilite {

enum LinkType : uint32_t {
    LINKTYPE_ETHERNET = 1,
    LINKTYPE_RAW = 101,
    LINKTYPE_LINUX_SLL = 113,
};

struct PcapPacket {
    uint64_t ts_ns = 0;      // timestamp in nanoseconds since epoch
    uint32_t orig_len = 0;   // length on the wire
    std::vector<uint8_t> data;  // captured bytes
};

// Reads classic pcap files: micro- and nanosecond variants, either byte order.
// pcapng is not supported (open() fails with a clear message).
class PcapReader {
public:
    bool open(const std::string& path);
    void close();

    // Returns true and fills `pkt` if a record was read.
    // Returns false at clean EOF (error() empty) or on a bad/truncated record (error() set).
    bool next(PcapPacket& pkt);

    uint32_t linktype() const { return linktype_; }
    uint32_t snaplen() const { return snaplen_; }
    bool nanosecond() const { return nano_; }
    const std::string& error() const { return error_; }

private:
    uint32_t rd32f(const uint8_t* p) const;

    std::ifstream f_;
    bool le_ = true;
    bool nano_ = false;
    uint32_t snaplen_ = 0;
    uint32_t linktype_ = 0;
    std::string error_;
};

}  // namespace dpilite
