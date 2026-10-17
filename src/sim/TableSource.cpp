#include <securecan/sim/TableSource.hpp>

#include <algorithm>
#include <cmath>
#include <stdexcept>
#include <utility>

namespace securecan {

TableSource::TableSource(std::vector<VehicleState> rows) : rows_(std::move(rows)) {
    if (rows_.empty()) {
        throw std::invalid_argument("TableSource: at least one row is required");
    }
    for (const auto& r : rows_) {
        if (!std::isfinite(r.t_s)) {
            throw std::invalid_argument("TableSource: non-finite timestamp");
        }
    }
    std::stable_sort(rows_.begin(), rows_.end(),
                     [](const VehicleState& a, const VehicleState& b) { return a.t_s < b.t_s; });
    for (std::size_t i = 1; i < rows_.size(); ++i) {
        if (rows_[i].t_s == rows_[i - 1].t_s) {
            throw std::invalid_argument("TableSource: duplicate timestamp");
        }
    }
}

double TableSource::duration_s() const { return rows_.back().t_s; }

VehicleState TableSource::at(double t) const {
    if (t <= rows_.front().t_s) {
        VehicleState s = rows_.front();
        s.t_s = t;
        return s;
    }
    if (t >= rows_.back().t_s) {
        VehicleState s = rows_.back();
        s.t_s = t;
        return s;
    }

    // `lo` = last row with t_s <= t, `hi` = first row with t_s > t.
    // t is strictly inside (front, back), so both exist. Using upper_bound makes
    // the discrete channels (gear, brake_on) switch exactly AT a keyframe's time.
    const auto hi = std::upper_bound(
        rows_.begin(), rows_.end(), t,
        [](double value, const VehicleState& row) { return value < row.t_s; });
    const auto lo = hi - 1;

    const double a = (t - lo->t_s) / (hi->t_s - lo->t_s);
    const auto lerp = [a](double x, double y) { return x + a * (y - x); };

    VehicleState s = *lo;  // gear and brake_on are held from the earlier row
    s.t_s = t;
    s.speed_kph = lerp(lo->speed_kph, hi->speed_kph);
    s.rpm = lerp(lo->rpm, hi->rpm);
    s.throttle_pct = lerp(lo->throttle_pct, hi->throttle_pct);
    s.brake_pressure_bar = lerp(lo->brake_pressure_bar, hi->brake_pressure_bar);
    s.steering_deg = lerp(lo->steering_deg, hi->steering_deg);
    s.x_m = lerp(lo->x_m, hi->x_m);
    s.y_m = lerp(lo->y_m, hi->y_m);
    return s;
}

}  // namespace securecan
