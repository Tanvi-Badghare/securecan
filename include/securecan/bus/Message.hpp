#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>

namespace securecan {

/// Microseconds since the bus clock's epoch (simulation time).
using TimestampUs = std::uint64_t;

/// Identifies a simulated node. Simulator metadata only: real CAN frames do
/// not carry a sender, so receivers and detectors must never use this field.
/// It exists so the evaluation harness has ground truth about who sent what.
using NodeId = std::uint8_t;

inline constexpr std::size_t kMaxDlc = 8;                ///< classic CAN payload limit
inline constexpr std::uint32_t kMaxStandardId = 0x7FF;   ///< 11-bit identifier
inline constexpr std::size_t kMacBytes = 4;              ///< truncated HMAC tag length

/// Security trailer: a freshness counter and a truncated MAC.
///
/// 8 data bytes + this 8-byte trailer is 16 bytes, which does not fit a classic
/// CAN frame. A frame that carries a trailer is therefore modelled as
/// CAN-FD-style (as real systems do when they authenticate full payloads).
/// See docs/security_design.md. Construction and checking live in
/// security/SecureFrame.hpp and security/Authenticator.hpp.
struct AuthTag {
    std::uint32_t counter = 0;
    std::array<std::uint8_t, kMacBytes> mac{};
};

[[nodiscard]] inline bool operator==(const AuthTag& a, const AuthTag& b) noexcept {
    return a.counter == b.counter && a.mac == b.mac;
}
[[nodiscard]] inline bool operator!=(const AuthTag& a, const AuthTag& b) noexcept { return !(a == b); }

/// One classic-CAN-style frame.
///
/// Design notes:
///  * `id` names the CONTENT of the frame (and its priority), not its sender.
///  * Only the first `dlc` bytes of `data` are meaningful.
///  * `timestamp_us` is stamped by the Bus when the frame is published
///    (arrival time), never trusted from the sender.
///  * `auth` is empty for an ordinary frame. When present it carries the
///    security trailer; the data bytes themselves are unchanged, so every
///    existing consumer keeps working.
struct Message {
    std::uint32_t id = 0;
    std::uint8_t dlc = 0;
    std::array<std::uint8_t, kMaxDlc> data{};
    TimestampUs timestamp_us = 0;
    NodeId sender = 0;
    std::optional<AuthTag> auth;

    /// True if the identifier fits in 11 bits and the DLC is legal.
    [[nodiscard]] constexpr bool is_valid() const noexcept {
        return id <= kMaxStandardId && dlc <= kMaxDlc;
    }
};

/// Frames are equal when id, dlc, timestamp, sender, trailer and the first `dlc`
/// payload bytes match. Bytes beyond `dlc` are padding and are ignored.
[[nodiscard]] inline bool operator==(const Message& a, const Message& b) noexcept {
    if (a.id != b.id || a.dlc != b.dlc || a.timestamp_us != b.timestamp_us ||
        a.sender != b.sender || a.auth != b.auth) {
        return false;
    }
    const std::size_t n = a.dlc <= kMaxDlc ? a.dlc : kMaxDlc;
    for (std::size_t i = 0; i < n; ++i) {
        if (a.data[i] != b.data[i]) return false;
    }
    return true;
}

[[nodiscard]] inline bool operator!=(const Message& a, const Message& b) noexcept {
    return !(a == b);
}

}  // namespace securecan
