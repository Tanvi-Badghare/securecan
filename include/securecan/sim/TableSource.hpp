#pragma once

#include <vector>

#include <securecan/sim/StateSource.hpp>

namespace securecan {

/// Piecewise-linear state source over a table of keyframes.
///  * Continuous channels (speed, rpm, throttle, pressure, steering, x, y)
///    are linearly interpolated.
///  * Discrete channels (gear, brake_on) HOLD the most recent keyframe's value,
///    switching exactly at that keyframe's time (never blended).
///  * Before the first / after the last keyframe the nearest keyframe is held.
class TableSource final : public StateSource {
public:
    /// Rows may be unsorted. Throws std::invalid_argument if `rows` is empty,
    /// contains a non-finite time, or two rows share the same time.
    explicit TableSource(std::vector<VehicleState> rows);

    [[nodiscard]] VehicleState at(double t_s) const override;
    [[nodiscard]] double duration_s() const override;
    [[nodiscard]] std::size_t size() const noexcept { return rows_.size(); }

private:
    std::vector<VehicleState> rows_;  // sorted by t_s, strictly increasing
};

}  // namespace securecan
