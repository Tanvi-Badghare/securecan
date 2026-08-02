#pragma once

#include "ECU.hpp"

namespace securecan {

// Simulates an engine ECU: rpm and speed ramp up on a straight, throttle
// tracks how hard the driver is on the pedal. Values are intentionally
// simple sine/ramp functions — the point is realistic-shaped data for the
// detection engine to reason about later, not a physics model.
class EngineECU : public ECU {
public:
    EngineECU(Bus& bus, std::chrono::milliseconds period);

protected:
    Message tick() override;

private:
    double time_s_{0.0};
};

} // namespace securecan