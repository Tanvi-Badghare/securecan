#include "securecan/ecu/BrakeECU.hpp"

#include <algorithm>
#include <cmath>

namespace securecan {

namespace {
constexpr uint32_t kBrakeArbitrationId = 0x080; // lower id than engine -> higher priority
} // namespace

BrakeECU::BrakeECU(Bus& bus, std::chrono::milliseconds period)
    : ECU("BrakeECU", kBrakeArbitrationId, bus, period) {}

Message BrakeECU::tick() {
    time_s_ += 0.01;

    double phase = std::fmod(time_s_, 7.0);
    // Zero pressure while accelerating (phase < 5.0), ramps up sharply
    // during the braking window (phase >= 5.0).
    double brake_pressure = phase < 5.0 ? 0.0 : std::min(100.0, (phase - 5.0) / 2.0 * 100.0);

    Message msg;
    msg.signals["brake_pressure_pct"] = brake_pressure;
    return msg;
}

} // namespace securecan