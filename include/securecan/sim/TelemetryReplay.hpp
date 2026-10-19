#pragma once

#include <cstddef>
#include <iosfwd>
#include <memory>
#include <string>
#include <vector>

#include <securecan/sim/StateSource.hpp>
#include <securecan/sim/VehicleState.hpp>

namespace securecan {

/// Modelling assumptions used to DERIVE the channels that public F1 telemetry
/// does not contain (steering angle, brake pressure). Everything produced from
/// these numbers is synthetic: document it, never present it as measured.
struct ReplayConfig {
    double wheelbase_m = 3.6;           ///< kinematic bicycle model
    double steering_ratio = 12.0;       ///< steering-wheel degrees per road-wheel degree
    double max_steering_deg = 270.0;    ///< clamp, matches the codec range
    double min_speed_mps = 5.0;         ///< below this, curvature is not trusted
    double brake_min_bar = 8.0;         ///< pressure whenever the brake flag is on
    double brake_bar_per_mps2 = 3.0;    ///< extra bar per m/s^2 of deceleration
    double max_brake_bar = 200.0;
    int smoothing_half_window = 2;      ///< moving average over 2*h+1 samples; 0 disables

    /// Throws std::invalid_argument if any value is non-physical.
    void validate() const;
};

/// What happened while reading a CSV. Print it: silent data cleaning is how
/// bad conclusions get published.
struct LoadReport {
    std::size_t rows_read = 0;                 ///< non-blank data rows seen
    std::size_t rows_used = 0;                 ///< rows that made it into the table
    std::size_t rows_dropped_invalid = 0;      ///< empty or non-finite fields
    std::size_t rows_dropped_non_monotonic = 0;///< time did not advance
    std::size_t values_clamped = 0;            ///< individual values forced into legal range
    double duration_s = 0.0;                   ///< length after shifting t to start at 0
};

/// CSV contract (header names are matched case-insensitively, any column order,
/// extra columns ignored):
///
///   t_s,speed_kph,rpm,throttle_pct,brake,gear,x_m,y_m
///
/// `brake` accepts 0/1 or true/false. Time is shifted so the first usable row
/// is t = 0. Raw channels only: steering and brake pressure are left at zero
/// here and filled by derive_channels().
///
/// Throws std::runtime_error for a missing required column, unparsable text
/// (message includes the line number) or fewer than 3 usable rows.
[[nodiscard]] std::vector<VehicleState> parse_telemetry_csv(std::istream& in,
                                                            LoadReport* report = nullptr);

/// Fills steering_deg and brake_pressure_bar from the path and speed:
///  * steering: heading from the smoothed x/y path -> yaw rate -> curvature ->
///    road-wheel angle (bicycle model) -> steering wheel. Positive = left.
///  * brake pressure: brake_min_bar + k * deceleration while brake_on, else 0.
/// Requires strictly increasing t_s.
void derive_channels(std::vector<VehicleState>& rows, const ReplayConfig& cfg = ReplayConfig{});

/// parse + derive on a file. Throws std::runtime_error if it cannot be opened.
[[nodiscard]] std::vector<VehicleState> load_telemetry_csv(const std::string& path,
                                                           const ReplayConfig& cfg = ReplayConfig{},
                                                           LoadReport* report = nullptr);

/// load + wrap in a TableSource, ready to drive the ECUs.
[[nodiscard]] std::unique_ptr<StateSource> make_replay_source(
    const std::string& path, const ReplayConfig& cfg = ReplayConfig{},
    LoadReport* report = nullptr);

/// Samples `src` at `sample_hz` and writes the raw-channel CSV described above.
/// Useful for exporting the demo scenario and for round-trip tests.
void write_telemetry_csv(const StateSource& src, std::ostream& out, double sample_hz);

}  // namespace securecan
