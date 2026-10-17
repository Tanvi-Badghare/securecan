#include <securecan/sim/DemoScenario.hpp>

#include <algorithm>
#include <array>
#include <cmath>
#include <vector>

#include <securecan/sim/TableSource.hpp>

namespace securecan {

double demo_rpm_per_kph(int gear) noexcept {
    // Illustrative ratios chosen so gear 8 at ~300 km/h gives ~10 500 rpm.
    static constexpr std::array<double, 9> kRpmPerKph = {0.0,  130.0, 90.0, 68.0, 55.0,
                                                         46.0, 41.0,  38.0, 35.0};
    if (gear < 0 || gear >= static_cast<int>(kRpmPerKph.size())) return 0.0;
    return kRpmPerKph[static_cast<std::size_t>(gear)];
}

namespace {

struct Key {
    double t_s;
    double speed_kph;
    double throttle_pct;
    bool brake_on;
    double pressure_bar;
    int gear;
    double steering_deg;
};

// Keyframes close together (0.05 s) bracket each gear change so the held
// gear and the interpolated rpm never disagree for long.
constexpr Key kKeys[] = {
    // t      speed thr  brk  bar  gear steer
    {0.00, 180.0, 100.0, false, 0.0, 6, 0.0},
    {2.00, 250.0, 100.0, false, 0.0, 7, 0.0},
    {4.00, 290.0, 100.0, false, 0.0, 8, 0.0},
    {5.95, 310.0, 100.0, true, 0.0, 8, 0.0},   // brake point: pedal starts to load
    {6.00, 309.0, 0.0, true, 60.0, 8, 0.0},
    {6.10, 300.0, 0.0, true, 150.0, 8, 0.0},
    {6.40, 270.0, 0.0, true, 150.0, 8, 0.0},
    {6.45, 269.0, 0.0, true, 150.0, 7, 0.0},
    {6.80, 235.0, 0.0, true, 150.0, 7, 0.0},
    {6.85, 234.0, 0.0, true, 140.0, 6, 0.0},
    {7.20, 197.0, 0.0, true, 130.0, 6, 0.0},
    {7.25, 196.0, 0.0, true, 130.0, 5, 0.0},
    {7.60, 158.0, 0.0, true, 110.0, 5, 0.0},
    {7.65, 157.0, 0.0, true, 110.0, 4, 0.0},
    {8.00, 118.0, 0.0, true, 90.0, 4, 0.0},
    {8.05, 117.0, 0.0, true, 90.0, 3, 5.0},    // turn-in
    {8.40, 92.0, 0.0, true, 60.0, 3, 25.0},
    {8.45, 91.0, 0.0, true, 55.0, 2, 25.0},
    {8.80, 80.0, 0.0, true, 30.0, 2, 50.0},
    {9.00, 77.0, 0.0, true, 10.0, 2, 60.0},
    {9.10, 77.0, 0.0, false, 0.0, 2, 60.0},    // brake release
    {9.30, 79.0, 15.0, false, 0.0, 2, 60.0},   // throttle comes back
    {9.80, 96.0, 55.0, false, 0.0, 2, 45.0},
    {9.95, 103.0, 65.0, false, 0.0, 2, 35.0},
    {10.00, 105.0, 70.0, false, 0.0, 3, 30.0},
    {10.50, 135.0, 100.0, false, 0.0, 3, 15.0},
    {10.55, 137.0, 100.0, false, 0.0, 4, 10.0},
    {11.20, 170.0, 100.0, false, 0.0, 4, 0.0},
    {11.25, 172.0, 100.0, false, 0.0, 5, 0.0},
    {12.00, 205.0, 100.0, false, 0.0, 5, 0.0},
    {12.05, 206.0, 100.0, false, 0.0, 6, 0.0},
    {13.00, 240.0, 100.0, false, 0.0, 6, 0.0},
    {13.05, 241.0, 100.0, false, 0.0, 7, 0.0},
    {14.00, 270.0, 100.0, false, 0.0, 7, 0.0},
};

constexpr std::size_t kKeyCount = sizeof(kKeys) / sizeof(kKeys[0]);

}  // namespace

std::unique_ptr<StateSource> make_demo_scenario() {
    constexpr double kPi = 3.14159265358979323846;
    constexpr double kWheelbaseM = 3.6;    // kinematic bicycle model
    constexpr double kSteerRatio = 12.0;   // steering-wheel deg per road-wheel deg

    std::vector<VehicleState> rows;
    rows.reserve(kKeyCount);

    double x = 0.0;
    double y = 0.0;
    double heading = 0.0;  // radians, counter-clockwise = left

    for (std::size_t i = 0; i < kKeyCount; ++i) {
        const Key& k = kKeys[i];
        if (i > 0) {
            // Integrate position from the previous keyframe (trapezoid on v, delta).
            const Key& p = kKeys[i - 1];
            const double dt = k.t_s - p.t_s;
            const double v = 0.5 * (k.speed_kph + p.speed_kph) / 3.6;
            const double steer = 0.5 * (k.steering_deg + p.steering_deg);
            const double delta = steer / kSteerRatio * kPi / 180.0;
            heading += v * std::tan(delta) / kWheelbaseM * dt;
            x += v * std::cos(heading) * dt;
            y += v * std::sin(heading) * dt;
        }

        VehicleState s;
        s.t_s = k.t_s;
        s.speed_kph = k.speed_kph;
        s.gear = k.gear;
        s.rpm = std::clamp(k.speed_kph * demo_rpm_per_kph(k.gear), 0.0, 15000.0);
        s.throttle_pct = k.throttle_pct;
        s.brake_on = k.brake_on;
        s.brake_pressure_bar = k.pressure_bar;
        s.steering_deg = k.steering_deg;
        s.x_m = x;
        s.y_m = y;
        rows.push_back(s);
    }
    return std::make_unique<TableSource>(std::move(rows));
}

}  // namespace securecan
