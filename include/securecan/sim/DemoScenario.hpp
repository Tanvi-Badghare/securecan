#pragma once

#include <memory>

#include <securecan/sim/StateSource.hpp>

namespace securecan {

/// A short, fully deterministic lap segment (~14 s): straight, heavy braking
/// with downshifts, a left-hand corner, and a throttle exit. rpm is computed
/// from speed and gear so the channels agree with each other.
[[nodiscard]] std::unique_ptr<StateSource> make_demo_scenario();

/// rpm per km/h for a gear (0 for neutral/invalid). Exposed so tests and the
/// future speed/rpm/gear detection rule share one definition.
[[nodiscard]] double demo_rpm_per_kph(int gear) noexcept;

}  // namespace securecan
