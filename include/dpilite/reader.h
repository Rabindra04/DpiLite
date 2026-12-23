#pragma once
// A bounds-checked cursor over a byte buffer.
//
// Every protocol parser in this project reads through this instead of indexing raw pointers.
// Once any read goes out of range the reader latches into a failed state: all further reads
// return 0 and ok() stays false, so a parser can read a whole header and check ok() once.
#include <cstddef>
#include <cstdint>

namespace dpilite {

class Reader {
public:
    Reader(const uint8_t* data, size_t len) : p_(data), n_(len) {}

    bool ok() const { return ok_; }
    size_t remaining() const { return ok_ ? n_ - pos_ : 0; }
    size_t pos() const { return pos_; }
    const uint8_t* cursor() const { return p_ + pos_; }

    uint8_t u8() {
        if (!need(1)) return 0;
        return p_[pos_++];
    }
    uint16_t u16() {
        if (!need(2)) return 0;
        const uint16_t v = static_cast<uint16_t>((p_[pos_] << 8) | p_[pos_ + 1]);
        pos_ += 2;
        return v;
    }
    uint32_t u24() {
        if (!need(3)) return 0;
        const uint32_t v = (static_cast<uint32_t>(p_[pos_]) << 16) |
                           (static_cast<uint32_t>(p_[pos_ + 1]) << 8) | p_[pos_ + 2];
        pos_ += 3;
        return v;
    }
    uint32_t u32() {
        if (!need(4)) return 0;
        const uint32_t v = (static_cast<uint32_t>(p_[pos_]) << 24) |
                           (static_cast<uint32_t>(p_[pos_ + 1]) << 16) |
                           (static_cast<uint32_t>(p_[pos_ + 2]) << 8) | p_[pos_ + 3];
        pos_ += 4;
        return v;
    }

    bool skip(size_t k) {
        if (!need(k)) return false;
        pos_ += k;
        return true;
    }

    // Carves out the next `k` bytes as their own Reader and advances past them.
    // The sub-reader cannot read beyond its `k` bytes even if the parent has more.
    Reader sub(size_t k) {
        if (!need(k)) return Reader(nullptr, 0, false);
        Reader r(p_ + pos_, k);
        pos_ += k;
        return r;
    }

    // Moves the cursor to an absolute offset (used for DNS name compression pointers).
    bool seek(size_t offset) {
        if (!ok_ || offset > n_) { ok_ = false; return false; }
        pos_ = offset;
        return true;
    }

    // Pointer to the start of the whole buffer (needed to follow DNS compression pointers).
    const uint8_t* base() const { return p_; }
    size_t size() const { return n_; }

private:
    Reader(const uint8_t* d, size_t n, bool ok) : p_(d), n_(n), ok_(ok) {}

    bool need(size_t k) {
        if (!ok_ || k > n_ - pos_) { ok_ = false; return false; }
        return true;
    }

    const uint8_t* p_;
    size_t n_;
    size_t pos_ = 0;
    bool ok_ = true;
};

}  // namespace dpilite
