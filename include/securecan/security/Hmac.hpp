#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <vector>

// Educational SHA-256 / HMAC-SHA256 (FIPS 180-4, RFC 2104). Verified against the
// NIST and RFC 4231 test vectors and cross-checked against Python's hashlib in
// the unit tests. It exists so the project builds with no external dependency.
// For anything real, use a vetted library (OpenSSL, libsodium, a hardware HSM):
// this code is not hardened against side channels beyond constant_time_equal().

namespace securecan {

using Digest = std::array<std::uint8_t, 32>;

class Sha256 {
public:
    Sha256() { reset(); }
    void reset();
    void update(const std::uint8_t* data, std::size_t len);
    /// Finalises and returns the digest. Call reset() before reusing the object.
    [[nodiscard]] Digest finish();

private:
    void compress(const std::uint8_t* block);

    std::array<std::uint32_t, 8> h_{};
    std::array<std::uint8_t, 64> buffer_{};
    std::size_t buffered_ = 0;
    std::uint64_t total_bytes_ = 0;
};

[[nodiscard]] Digest sha256(const std::uint8_t* data, std::size_t len);
[[nodiscard]] Digest sha256(const std::vector<std::uint8_t>& data);

[[nodiscard]] Digest hmac_sha256(const std::uint8_t* key, std::size_t key_len,
                                 const std::uint8_t* message, std::size_t message_len);
[[nodiscard]] Digest hmac_sha256(const std::vector<std::uint8_t>& key,
                                 const std::vector<std::uint8_t>& message);

/// Compares n bytes without an early exit, so timing does not reveal how many
/// leading bytes matched. Use it for every MAC comparison; never memcmp.
[[nodiscard]] bool constant_time_equal(const std::uint8_t* a, const std::uint8_t* b,
                                       std::size_t n) noexcept;

}  // namespace securecan
