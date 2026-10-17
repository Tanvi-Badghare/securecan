#pragma once

#include <chrono>
#include <cstdint>

#include <securecan/bus/Message.hpp>

namespace securecan {

/// Arbitration IDs. Lower value = higher priority on a real CAN bus.
/// Keep in sync with docs/signals.md.
namespace can_id {
inline constexpr std::uint32_t BRAKE_STATUS = 0x100;
inline constexpr std::uint32_t ENGINE_STATUS = 0x110;
inline constexpr std::uint32_t STEERING_STATUS = 0x120;
}  // namespace can_id

/// Simulator node identifiers (ground-truth metadata, see Message::sender).
namespace node {
inline constexpr NodeId ENGINE = 1;
inline constexpr NodeId BRAKE = 2;
inline constexpr NodeId STEERING = 3;
inline constexpr NodeId ATTACKER = 200;
}  // namespace node

/// Nominal transmit periods, used by ECUs and (later) the timing detector.
namespace tx_period {
inline constexpr std::chrono::microseconds BRAKE_STATUS{10'000};
inline constexpr std::chrono::microseconds ENGINE_STATUS{10'000};
inline constexpr std::chrono::microseconds STEERING_STATUS{10'000};
}  // namespace tx_period

/// Human-readable frame name for logs; "UNKNOWN" for unmapped IDs.
[[nodiscard]] constexpr const char* name_of(std::uint32_t id) noexcept {
    switch (id) {
        case can_id::BRAKE_STATUS: return "BRAKE_STATUS";
        case can_id::ENGINE_STATUS: return "ENGINE_STATUS";
        case can_id::STEERING_STATUS: return "STEERING_STATUS";
        default: return "UNKNOWN";
    }
}

}  // namespace securecan
