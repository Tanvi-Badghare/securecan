#pragma once

#include <algorithm>
#include <cmath>
#include <cstddef>
#include <cstdint>
#include <optional>

#include <securecan/bus/Message.hpp>
#include <securecan/bus/MessageId.hpp>

// Encoding contract for docs/signals.md. All multi-byte values are
// little-endian. Encoding clamps to the legal range, then rounds to the
// nearest raw step. Decoding REJECTS anything illegal instead of guessing.

namespace securecan {

struct EngineSignals {
    double rpm = 0.0;
    double throttle_pct = 0.0;
    double speed_kph = 0.0;
    std::uint8_t gear = 0;     ///< 0 = neutral, 1..8
    std::uint8_t counter = 0;  ///< rolling liveness counter (NOT the security counter)
};

struct BrakeSignals {
    double pressure_bar = 0.0;
    bool brake_on = false;
    std::uint8_t counter = 0;
};

struct SteeringSignals {
    double angle_deg = 0.0;  ///< positive = left
    std::uint8_t counter = 0;
};

namespace codec {
inline constexpr double kRpmMax = 15000.0;       // 1 rpm / bit
inline constexpr double kThrottleScale = 0.5;    // 0.5 % / bit
inline constexpr double kThrottleMax = 100.0;
inline constexpr double kSpeedScale = 0.01;      // 0.01 km/h / bit
inline constexpr double kSpeedMax = 400.0;
inline constexpr double kPressureScale = 0.1;    // 0.1 bar / bit
inline constexpr double kPressureMax = 200.0;
inline constexpr double kSteeringScale = 0.1;    // 0.1 deg / bit
inline constexpr double kSteeringMax = 270.0;
inline constexpr std::uint8_t kGearMax = 8;

namespace detail {

/// Non-finite inputs (NaN, +/-inf) encode as 0 rather than invoking UB.
inline double sanitize(double v) { return std::isfinite(v) ? v : 0.0; }

inline std::uint16_t to_raw_u16(double physical, double scale, double max_physical) {
    const double v = std::clamp(sanitize(physical), 0.0, max_physical);
    return static_cast<std::uint16_t>(std::lround(v / scale));
}

inline std::int16_t to_raw_i16(double physical, double scale, double max_abs) {
    const double v = std::clamp(sanitize(physical), -max_abs, max_abs);
    return static_cast<std::int16_t>(std::lround(v / scale));
}

inline void put_u16(Message& m, std::size_t i, std::uint16_t v) {
    m.data[i] = static_cast<std::uint8_t>(v & 0xFFu);
    m.data[i + 1] = static_cast<std::uint8_t>(v >> 8);
}

inline std::uint16_t get_u16(const Message& m, std::size_t i) {
    return static_cast<std::uint16_t>(m.data[i] | (m.data[i + 1] << 8));
}

}  // namespace detail
}  // namespace codec

// ---------------------------------------------------------------- Engine

/// 0x110 ENGINE_STATUS, DLC 8:
///   [0..1] rpm u16 | [2] throttle u8 (0.5 %) | [3] gear u8 |
///   [4..5] speed u16 (0.01 km/h) | [6] reserved | [7] counter
[[nodiscard]] inline Message encode(const EngineSignals& s) {
    using namespace codec;
    Message m;
    m.id = can_id::ENGINE_STATUS;
    m.dlc = 8;
    detail::put_u16(m, 0, detail::to_raw_u16(s.rpm, 1.0, kRpmMax));
    m.data[2] = static_cast<std::uint8_t>(
        detail::to_raw_u16(s.throttle_pct, kThrottleScale, kThrottleMax));
    m.data[3] = std::min(s.gear, kGearMax);
    detail::put_u16(m, 4, detail::to_raw_u16(s.speed_kph, kSpeedScale, kSpeedMax));
    m.data[6] = 0;
    m.data[7] = s.counter;
    return m;
}

[[nodiscard]] inline std::optional<EngineSignals> decode_engine(const Message& m) {
    using namespace codec;
    if (m.id != can_id::ENGINE_STATUS || m.dlc != 8) return std::nullopt;

    const std::uint16_t rpm_raw = detail::get_u16(m, 0);
    const std::uint8_t throttle_raw = m.data[2];
    const std::uint8_t gear = m.data[3];
    const std::uint16_t speed_raw = detail::get_u16(m, 4);

    if (rpm_raw > static_cast<std::uint16_t>(kRpmMax)) return std::nullopt;
    if (throttle_raw > static_cast<std::uint8_t>(kThrottleMax / kThrottleScale)) return std::nullopt;
    if (gear > kGearMax) return std::nullopt;
    if (speed_raw > static_cast<std::uint16_t>(kSpeedMax / kSpeedScale)) return std::nullopt;

    EngineSignals s;
    s.rpm = static_cast<double>(rpm_raw);
    s.throttle_pct = throttle_raw * kThrottleScale;
    s.gear = gear;
    s.speed_kph = speed_raw * kSpeedScale;
    s.counter = m.data[7];
    return s;
}

// ----------------------------------------------------------------- Brake

/// 0x100 BRAKE_STATUS, DLC 4:
///   [0..1] pressure u16 (0.1 bar) | [2] brake_on (0/1) | [3] counter
[[nodiscard]] inline Message encode(const BrakeSignals& s) {
    using namespace codec;
    Message m;
    m.id = can_id::BRAKE_STATUS;
    m.dlc = 4;
    detail::put_u16(m, 0, detail::to_raw_u16(s.pressure_bar, kPressureScale, kPressureMax));
    m.data[2] = s.brake_on ? 1 : 0;
    m.data[3] = s.counter;
    return m;
}

[[nodiscard]] inline std::optional<BrakeSignals> decode_brake(const Message& m) {
    using namespace codec;
    if (m.id != can_id::BRAKE_STATUS || m.dlc != 4) return std::nullopt;

    const std::uint16_t pressure_raw = detail::get_u16(m, 0);
    if (pressure_raw > static_cast<std::uint16_t>(kPressureMax / kPressureScale)) return std::nullopt;
    if (m.data[2] > 1) return std::nullopt;

    BrakeSignals s;
    s.pressure_bar = pressure_raw * kPressureScale;
    s.brake_on = m.data[2] == 1;
    s.counter = m.data[3];
    return s;
}

// -------------------------------------------------------------- Steering

/// 0x120 STEERING_STATUS, DLC 4:
///   [0..1] angle i16 (0.1 deg, two's complement) | [2] reserved | [3] counter
[[nodiscard]] inline Message encode(const SteeringSignals& s) {
    using namespace codec;
    Message m;
    m.id = can_id::STEERING_STATUS;
    m.dlc = 4;
    const std::int16_t raw = detail::to_raw_i16(s.angle_deg, kSteeringScale, kSteeringMax);
    detail::put_u16(m, 0, static_cast<std::uint16_t>(raw));
    m.data[2] = 0;
    m.data[3] = s.counter;
    return m;
}

[[nodiscard]] inline std::optional<SteeringSignals> decode_steering(const Message& m) {
    using namespace codec;
    if (m.id != can_id::STEERING_STATUS || m.dlc != 4) return std::nullopt;

    const auto raw = static_cast<std::int16_t>(detail::get_u16(m, 0));
    const int limit = static_cast<int>(kSteeringMax / kSteeringScale);
    if (raw > limit || raw < -limit) return std::nullopt;

    SteeringSignals s;
    s.angle_deg = raw * kSteeringScale;
    s.counter = m.data[3];
    return s;
}

}  // namespace securecan
