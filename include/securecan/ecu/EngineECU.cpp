#include "securecan/ecu/EngineECU.hpp"

#include <algorithm>
#include <cmath>

namespace securecan {

namespace {
constexpr uint32_t kEngineArbitrationId = 0x100; // low id -> high bus priority
} // namespace

EngineECU::EngineECU(Bus& bus, std::chrono::milliseconds period)
    : ECU("EngineECU", kEngineArbitrationId, bus, period) {}

Message EngineECU::tick() {
    time_s_ += 0.01;

    // Ramp speed/rpm up over ~7s then back off, like accelerating down a
    // straight and lifting for the next corner.
    double phase = std::fmod(time_s_, 7.0);
    double throttle = phase < 5.0 ? std::min(1.0, phase / 1.5) : std::max(0.0, (7.0 - phase) / 2.0);

    double rpm = 3000.0 + throttle * 8500.0;
    double speed = 20.0 + throttle * 210.0;

    Message msg;
    msg.signals["rpm"] = rpm;
    msg.signals["speed_kmh"] = speed;
    msg.signals["throttle_pct"] = throttle * 100.0;
    return msg;
}

} // namespace securecan