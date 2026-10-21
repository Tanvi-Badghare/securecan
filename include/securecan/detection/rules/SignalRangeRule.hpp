#pragma once

#include <vector>

#include <securecan/detection/Rule.hpp>

namespace securecan {

/// Starting values, NOT calibrated truth: tune them on clean laps and record
/// the numbers you used (docs/test_plan.md). Limits are deliberately loose so
/// a genuine car never trips them; they exist to catch physically impossible
/// jumps, which is what forged or injected values usually produce.
struct SignalRangeConfig {
    bool flag_unknown_ids = true;   ///< frames whose ID is not in the signal map
    bool flag_malformed = true;     ///< known ID but wrong DLC or illegal raw value

    double max_speed_decel_kph_per_s = 6.0 * 9.80665 * 3.6;   ///< ~6 g braking = 212 km/h/s
    double max_speed_accel_kph_per_s = 3.0 * 9.80665 * 3.6;   ///< ~3 g          = 106 km/h/s
    double max_rpm_per_s = 100'000.0;           ///< a gear change moves rpm ~40 000/s
    double max_throttle_pct_per_s = 5'000.0;    ///< full travel in 20 ms
    double max_brake_bar_per_s = 5'000.0;       ///< full pressure in 40 ms
    double max_steering_deg_per_s = 1'500.0;    ///< full lock-to-lock in ~0.4 s

    /// Time differences are floored at this value before dividing. Two frames
    /// with the same ID at (almost) the same instant therefore still count as a
    /// huge rate of change instead of being skipped, which is exactly what an
    /// injected duplicate looks like.
    TimestampUs min_dt_us = 1'000;
};

/// Checks that need no other signal:
///   * unknown_id        a frame ID outside the signal map
///   * malformed_frame   known ID, but DLC or a raw value is illegal
///   * speed_slew, rpm_slew, throttle_slew, brake_pressure_slew, steering_slew
///                       the value changed faster than physics allows between
///                       two consecutive frames of the same ID (Critical)
///
/// Frames that arrive out of order (timestamp older than the last accepted
/// frame of that signal) are ignored for rate checks, never divided by.
class SignalRangeRule final : public Rule {
public:
    explicit SignalRangeRule(SignalRangeConfig config = SignalRangeConfig{});

    [[nodiscard]] const char* name() const noexcept override { return "signal_range"; }
    void on_message(const Message& msg, std::vector<Alert>& out) override;
    void reset() override;

    [[nodiscard]] const SignalRangeConfig& config() const noexcept { return config_; }

private:
    struct Track {
        bool valid = false;
        TimestampUs t_us = 0;
        double value = 0.0;
    };

    void check_slew(Track& track, double value, const Message& msg, double max_up_per_s,
                    double max_down_per_s, const char* rule, const char* label,
                    const char* unit, std::vector<Alert>& out);

    SignalRangeConfig config_;
    Track speed_, rpm_, throttle_, pressure_, steering_;
};

}  // namespace securecan
