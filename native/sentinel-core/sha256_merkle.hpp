#pragma once
// Zero-Dependency NIST FIPS 180-4 SHA-256 & RFC 6962 Binary Merkle Tree (C++20)
// Used by Sentinel-Linux File Integrity Monitoring (FIM) & cryptographic baseline proofs.

#include <array>
#include <cstdint>
#include <cstring>
#include <iomanip>
#include <sstream>
#include <string>
#include <vector>

namespace sentinel {

using Digest = std::array<uint8_t, 32>;

inline constexpr std::array<uint32_t, 64> SHA256_K = {
    0x428a2f98u, 0x71374491u, 0xb5c0fbcfu, 0xe9b5dba5u, 0x3956c25bu, 0x59f111f1u, 0x923f82a4u, 0xab1c5ed5u,
    0xd807aa98u, 0x12835b01u, 0x243185beu, 0x550c7dc3u, 0x72be5d74u, 0x80deb1feu, 0x9bdc06a7u, 0xc19bf174u,
    0xe49b69c1u, 0xefbe4786u, 0x0fc19dc6u, 0x240ca1ccu, 0x2de92c6fu, 0x4a7484aau, 0x5cb0a9dcu, 0x76f988dau,
    0x983e5152u, 0xa831c66du, 0xb00327c8u, 0xbf597fc7u, 0xc6e00bf3u, 0xd5a79147u, 0x06ca6351u, 0x14292967u,
    0x27b70a85u, 0x2e1b2138u, 0x4d2c6dfcu, 0x53380d13u, 0x650a7354u, 0x766a0abbu, 0x81c2c92eu, 0x92722c85u,
    0xa2bfe8a1u, 0xa81a664bu, 0xc24b8b70u, 0xc76c51a3u, 0xd192e819u, 0xd6990624u, 0xf40e3585u, 0x106aa070u,
    0x19a4c116u, 0x1e376c08u, 0x2748774cu, 0x34b0bcb5u, 0x391c0cb3u, 0x4ed8aa4au, 0x5b9cca4fu, 0x682e6ff3u,
    0x748f82eeu, 0x78a5636fu, 0x84c87814u, 0x8cc70208u, 0x90befffau, 0xa4506cebu, 0xbef9a3f7u, 0xc67178f2u
};

inline uint32_t rotr32(uint32_t x, uint32_t n) noexcept {
    return (x >> n) | (x << (32u - n));
}

class Sha256 {
public:
    Sha256() noexcept { reset(); }

    void reset() noexcept {
        h_ = {0x6a09e667u, 0xbb67ae85u, 0x3c6ef372u, 0xa54ff53au,
              0x510e527fu, 0x9b05688cu, 0x1f83d9abu, 0x5be0cd19u};
        buf_len_ = 0;
        total_bytes_ = 0;
    }

    void update(const uint8_t* data, size_t len) noexcept {
        if (len == 0) return;
        total_bytes_ += len;
        size_t off = 0;
        if (buf_len_ > 0 && buf_len_ < 64) {
            const size_t space = 64 - buf_len_;
            const size_t take = (len < space) ? len : space;
            std::memcpy(buf_.data() + buf_len_, data, take);
            buf_len_ += take;
            off += take;
            if (buf_len_ == 64) {
                compress(buf_.data());
                buf_len_ = 0;
            }
        }
        while (off + 64 <= len) {
            compress(data + off);
            off += 64;
        }
        if (off < len) {
            buf_len_ = len - off;
            std::memcpy(buf_.data(), data + off, buf_len_);
        }
    }

    void update_str(const std::string& s) noexcept {
        update(reinterpret_cast<const uint8_t*>(s.data()), s.size());
    }

    Digest finalize() const noexcept {
        Sha256 copy = *this;
        const uint64_t bit_len = copy.total_bytes_ * 8u;
        copy.buf_[copy.buf_len_++] = 0x80u;
        if (copy.buf_len_ > 56) {
            std::memset(copy.buf_.data() + copy.buf_len_, 0, 64 - copy.buf_len_);
            copy.compress(copy.buf_.data());
            copy.buf_len_ = 0;
        }
        std::memset(copy.buf_.data() + copy.buf_len_, 0, 56 - copy.buf_len_);
        for (int i = 0; i < 8; ++i) {
            copy.buf_[56 + i] = static_cast<uint8_t>((bit_len >> (56 - 8 * i)) & 0xffu);
        }
        copy.compress(copy.buf_.data());

        Digest out{};
        for (size_t i = 0; i < 8; ++i) {
            out[i * 4 + 0] = static_cast<uint8_t>((copy.h_[i] >> 24) & 0xffu);
            out[i * 4 + 1] = static_cast<uint8_t>((copy.h_[i] >> 16) & 0xffu);
            out[i * 4 + 2] = static_cast<uint8_t>((copy.h_[i] >> 8) & 0xffu);
            out[i * 4 + 3] = static_cast<uint8_t>(copy.h_[i] & 0xffu);
        }
        return out;
    }

private:
    std::array<uint32_t, 8> h_{};
    std::array<uint8_t, 64> buf_{};
    size_t buf_len_{0};
    uint64_t total_bytes_{0};

    void compress(const uint8_t* block) noexcept {
        uint32_t w[64];
        for (size_t i = 0; i < 16; ++i) {
            w[i] = (static_cast<uint32_t>(block[i * 4 + 0]) << 24) |
                   (static_cast<uint32_t>(block[i * 4 + 1]) << 16) |
                   (static_cast<uint32_t>(block[i * 4 + 2]) << 8) |
                   (static_cast<uint32_t>(block[i * 4 + 3]));
        }
        for (size_t i = 16; i < 64; ++i) {
            const uint32_t s0 = rotr32(w[i - 15], 7) ^ rotr32(w[i - 15], 18) ^ (w[i - 15] >> 3);
            const uint32_t s1 = rotr32(w[i - 2], 17) ^ rotr32(w[i - 2], 19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16] + s0 + w[i - 7] + s1;
        }
        uint32_t a = h_[0], b = h_[1], c = h_[2], d = h_[3];
        uint32_t e = h_[4], f = h_[5], g = h_[6], hh = h_[7];
        for (size_t i = 0; i < 64; ++i) {
            const uint32_t S1 = rotr32(e, 6) ^ rotr32(e, 11) ^ rotr32(e, 25);
            const uint32_t ch = (e & f) ^ ((~e) & g);
            const uint32_t t1 = hh + S1 + ch + SHA256_K[i] + w[i];
            const uint32_t S0 = rotr32(a, 2) ^ rotr32(a, 13) ^ rotr32(a, 22);
            const uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
            const uint32_t t2 = S0 + maj;
            hh = g; g = f; f = e; e = d + t1;
            d = c; c = b; b = a; a = t1 + t2;
        }
        h_[0] += a; h_[1] += b; h_[2] += c; h_[3] += d;
        h_[4] += e; h_[5] += f; h_[6] += g; h_[7] += hh;
    }
};

inline Digest sha256_bytes(const uint8_t* data, size_t len) noexcept {
    Sha256 h;
    h.update(data, len);
    return h.finalize();
}

inline std::string digest_to_hex(const Digest& d) {
    static constexpr char HEX[] = "0123456789abcdef";
    std::string s;
    s.reserve(64);
    for (uint8_t b : d) {
        s.push_back(HEX[b >> 4]);
        s.push_back(HEX[b & 0x0fu]);
    }
    return s;
}

/// RFC 6962 domain-separated Merkle root over ordered leaf digests (0x00 leaf / 0x01 node).
inline Digest compute_merkle_root(const std::vector<Digest>& leaves) {
    if (leaves.empty()) {
        return sha256_bytes(nullptr, 0);
    }
    std::vector<Digest> level;
    level.reserve(leaves.size());
    for (const auto& leaf : leaves) {
        uint8_t leaf_buf[33];
        leaf_buf[0] = 0x00u;
        std::memcpy(leaf_buf + 1, leaf.data(), 32);
        level.push_back(sha256_bytes(leaf_buf, sizeof(leaf_buf)));
    }
    while (level.size() > 1) {
        std::vector<Digest> next;
        next.reserve((level.size() + 1) / 2);
        for (size_t i = 0; i < level.size(); i += 2) {
            if (i + 1 < level.size()) {
                uint8_t node_buf[65];
                node_buf[0] = 0x01u;
                std::memcpy(node_buf + 1, level[i].data(), 32);
                std::memcpy(node_buf + 33, level[i + 1].data(), 32);
                next.push_back(sha256_bytes(node_buf, sizeof(node_buf)));
            } else {
                next.push_back(level[i]);
            }
        }
        level = std::move(next);
    }
    return level[0];
}

inline std::string json_escape(const std::string& in) {
    std::string out;
    out.reserve(in.size() + 8);
    const size_t n = in.size();
    for (size_t i = 0; i < n;) {
        const unsigned char c = static_cast<unsigned char>(in[i]);
        if (c < 0x80u) {
            switch (c) {
                case '"': out += "\\\""; break;
                case '\\': out += "\\\\"; break;
                case '\b': out += "\\b"; break;
                case '\f': out += "\\f"; break;
                case '\n': out += "\\n"; break;
                case '\r': out += "\\r"; break;
                case '\t': out += "\\t"; break;
                default:
                    if (c < 0x20u || c == 0x7fu) {
                        char buf[8];
                        std::snprintf(buf, sizeof(buf), "\\u%04x", c);
                        out += buf;
                    } else {
                        out.push_back(static_cast<char>(c));
                    }
            }
            ++i;
            continue;
        }
        // Validate RFC 3629 UTF-8 multi-byte sequences so non-UTF-8 Linux paths/comm never break UTF-8 JSON.
        size_t seq_len = 0;
        if (c >= 0xc2u && c <= 0xdfu && i + 1 < n) {
            const unsigned char b1 = static_cast<unsigned char>(in[i + 1]);
            if ((b1 & 0xc0u) == 0x80u) seq_len = 2;
        } else if (c >= 0xe0u && c <= 0xefu && i + 2 < n) {
            const unsigned char b1 = static_cast<unsigned char>(in[i + 1]);
            const unsigned char b2 = static_cast<unsigned char>(in[i + 2]);
            if ((b1 & 0xc0u) == 0x80u && (b2 & 0xc0u) == 0x80u &&
                !(c == 0xe0u && b1 < 0xa0u) && !(c == 0xedu && b1 >= 0xa0u)) {
                seq_len = 3;
            }
        } else if (c >= 0xf0u && c <= 0xf4u && i + 3 < n) {
            const unsigned char b1 = static_cast<unsigned char>(in[i + 1]);
            const unsigned char b2 = static_cast<unsigned char>(in[i + 2]);
            const unsigned char b3 = static_cast<unsigned char>(in[i + 3]);
            if ((b1 & 0xc0u) == 0x80u && (b2 & 0xc0u) == 0x80u && (b3 & 0xc0u) == 0x80u &&
                !(c == 0xf0u && b1 < 0x90u) && !(c == 0xf4u && b1 >= 0x90u)) {
                seq_len = 4;
            }
        }
        if (seq_len > 0) {
            out.append(in, i, seq_len);
            i += seq_len;
        } else {
            char buf[8];
            std::snprintf(buf, sizeof(buf), "\\\\x%02x", c);
            out += buf;
            ++i;
        }
    }
    return out;
}

} // namespace sentinel
