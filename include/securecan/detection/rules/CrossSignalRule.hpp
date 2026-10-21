#pragma once

#include <array>
#include <cstdint>
#include <deque>
#include <vector>

#include <securecan/detection/Rule.hpp>
#include <securecan/detection/Sustained.hpp>

namespace securecan {

/// Starting values, NOT calibrated truth (see SignalRangeConfig).
struct CrossSignalConfig {
    /// A cached signal older than this (relative to the newest frame) is
    /// "stale" and takes no part in any check. A silent ECU is the timing
    /// rule's problem; it must not freeze an old value into a cross-check.
    TimestampUs max_signal_age_us = 50'000;

    // throttle_brake_overlap: both pedals hard on for a sustained time.
    // Brief overlap is normal driving, hence the duration.
    bool check_throttle_brake_overlap = true;
    double overlap_throttle_pct = 20.0;
    double overlap_pressure_bar = 20.0;
    TimestampUs overlap_min_duration_us = 300'000;

    // brake_flag_pressure_mismatch: the on/off flag and the pressure disagree.
    bool check_brake_flag_consistency = true;
    double flag_on_min_bar = 2.0;      ///< flag on but pressure below this
    double flag_off_max_bar = 20.0;    ///< flag off but pressure above this
    TimestampUs flag_min_duration_us = 200'000;

    // speed_rpm_gear_mismatch: rpm should be about rpm_per_kph[gear] * speed.
    // Needs a ratio table for the car/track being simulated; gears with ratio 0
    // (and the whole check, if the table is all zero) are skipped.
    bool check_speed_rpm_gear = true;
    std::array<double, 9> rpm_per_kph{};   ///< index = gear 0..8
    double gear_min_speed_kph = 30.0;      ///< below this, clutch/standstill makes the ratio meaningless
    double gear_tolerance = 0.20;          ///< allowed relative error
    TimestampUs gear_min_duration_us = 200'000;

    // unexplained_deceleration: the car slows hard with no brake and no throttle.
    bool check_unexplained_decel = true;
    double decel_threshold_mps2 = 2.0 * 9.80665;  ///< ~2 g; calibrate on lift-and-coast laps
    double decel_max_throttle_pct = 5.0;
    TimestampUs decel_window_us = 100'000;        ///< deceleration is measured over this span
    TimestampUs decel_min_duration_us = 200'000;
};

/// Checks that relate signals from different ECUs. Alerts (all Warning):
///   throttle_brake_overlap, brake_flag_pressure_mismatch,
///   speed_rpm_gear_mismatch, unexplained_deceleration
///
/// It keeps the latest decoded engine and brake values and re-evaluates every
/// check on each relevant frame. Out-of-order frames of a signal are ignored.
class CrossSignalRule final : public Rule {
public:
    explicit CrossSignalRule(CrossSignalConfig config = CrossSignalConfig{});

    [[nodiscard]] const char* name() const noexcept override { return "cross_signal"; }
    void on_message(const Message& msg, std::vector<Alert>& out) override;
    void reset() override;

    [[nodiscard]] const CrossSignalConfig& config() const noexcept { return config_; }

private:
    struct EngineState {
        bool valid = false;
        TimestampUs t_us = 0;
        double rpm = 0.0, throttle_pct = 0.0, speed_kph = 0.0;
        int gear = 0;
    };
    struct BrakeState {
        bool valid = false;
        TimestampUs t_us = 0;
        double pressure_bar = 0.0;
        bool on = false;
    };
    struct SpeedSample {
        TimestampUs t_us;
        double kph;
    };

    void update_deceleration(TimestampUs t_us, double speed_kph);
    void evaluate(const Message& msg, std::vector<Alert>& out);

    CrossSignalConfig config_;
    EngineState engine_;
    BrakeState brake_;
    TimestampUs now_us_ = 0;

    std::deque<SpeedSample> speed_history_;
    bool decel_valid_ = false;
    double decel_mps2_ = 0.0;

    Sustained overlap_, flag_low_, flag_high_, gear_, decel_;
};

}  // namespace securecan
