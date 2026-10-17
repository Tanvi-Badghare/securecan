#pragma once

namespace securecan {

/// The single "world state" every ECU reads from. ECUs are views of this
/// struct, which is what keeps their messages physically consistent.
struct VehicleState {
    double t_s = 0.0;                 ///< scenario time, seconds
    double speed_kph = 0.0;
    double rpm = 0.0;
    double throttle_pct = 0.0;        ///< 0..100
    double brake_pressure_bar = 0.0;  ///< 0..200 (derived/synthetic for real F1 data)
    bool brake_on = false;
    int gear = 0;                     ///< 0 = neutral, 1..8
    double steering_deg = 0.0;        ///< positive = left (derived/synthetic for real F1 data)
    double x_m = 0.0;
    double y_m = 0.0;
};

}  // namespace securecan
