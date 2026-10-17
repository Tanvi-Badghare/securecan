#pragma once

#include <securecan/sim/VehicleState.hpp>

namespace securecan {

/// Anything that can answer "what is the vehicle doing at time t?".
/// Implementations must be safe to call concurrently from several ECU threads
/// (i.e. `at()` is const and has no hidden mutable state).
class StateSource {
public:
    virtual ~StateSource() = default;

    [[nodiscard]] virtual VehicleState at(double t_s) const = 0;
    [[nodiscard]] virtual double duration_s() const = 0;
};

}  // namespace securecan
