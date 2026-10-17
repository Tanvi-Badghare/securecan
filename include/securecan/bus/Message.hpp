#pragma once

#include <array>
#include <cstddef>
#include <cstdint>

namespace securecan {

/// Microseconds since the bus clock's epoch (simulation time).
using TimestampUs = std::uint64_t;

/// Identifies a simulated node. Simulator metadata only: real CAN frames do
/// not carry a sender, so receivers and detectors must never use this field.
/// It exists so the evaluation harness has ground truth about who sent what.
using NodeId = std::uint8_t;

inline constexpr std::size_t kMaxDlc = 8;                ///< classic CAN payload limit
inline constexpr std::uint32_t kMaxStandardId = 0x7FF;   ///< 11-bit identifier

/// One classic-CAN-style frame.
///
/// Design notes:
///  * `id` names the CONTENT of the frame (and its priority), not its sender.
///  * Only the first `dlc` bytes of `data` are meaningful.
///  * `timestamp_us` is stamped by the Bus when the frame is published
///    (arrival time), never trusted from the sender.
///  * Authentication data (counter, MAC) deliberately lives in a separate
///    SecureFrame type (Milestone C) so this struct stays a faithful 8-byte frame.
struct Message {
    std::uint32_t id = 0;
    std::uint8_t dlc = 0;
    std::array<std::uint8_t, kMaxDlc> data{};
    TimestampUs timestamp_us = 0;
    NodeId sender = 0;

    /// True if the identifier fits in 11 bits and the DLC is legal.
    [[nodiscard]] constexpr bool is_valid() const noexcept {
        return id <= kMaxStandardId && dlc <= kMaxDlc;
    }
};

/// Frames are equal when id, dlc, timestamp, sender and the first `dlc`
/// payload bytes match. Bytes beyond `dlc` are padding and are ignored.
[[nodiscard]] inline bool operator==(const Message& a, const Message& b) noexcept {
    if (a.id != b.id || a.dlc != b.dlc || a.timestamp_us != b.timestamp_us ||
        a.sender != b.sender) {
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
