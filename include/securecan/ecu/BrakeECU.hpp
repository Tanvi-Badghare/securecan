#pragma once

#include "ECU.hpp"

namespace securecan {

// Simulates a brake ECU. On the same 7s straight-then-brake cycle as
// EngineECU, brake pressure stays at 0 during acceleration and spikes
// during the braking phase — this deliberate coupling is what the
// detection engine's cross-state rule will later check against
// TelemetryECU's deceleration reading.
class BrakeECU : public ECU {
public:
    BrakeECU(Bus& bus, std::chrono::milliseconds period);

protected:
    Message tick() override;

private:
    double time_s_{0.0};
};

} // namespace securecan