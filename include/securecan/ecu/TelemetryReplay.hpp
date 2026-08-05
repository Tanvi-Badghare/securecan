#pragma once

#include <optional>
#include <string>
#include <vector>

namespace securecan {

// One row of real (or placeholder) F1 telemetry.
// brake_on is deliberately boolean, matching what F1 timing data actually
// records — real telemetry does not give a continuous brake percentage.
// See docs/DATA_PROVENANCE.md for exactly what is raw vs derived.
struct TelemetryRow {
    double time_s;
    double speed_kmh;
    double rpm;
    double throttle_pct;
    bool brake_on;
    int ngear;
    double distance_m;
};

// Loads a CSV of real lap telemetry and serves rows by elapsed time, so
// EngineECU/BrakeECU/TelemetryECU can replay an actual recorded lap instead
// of (or alongside) the synthetic sine-wave generator.
//
// CSV columns expected, in order:
//   time_s,speed_kmh,rpm,throttle_pct,brake_on,ngear,distance_m
class TelemetryReplay {
public:
    // Returns std::nullopt if the file can't be opened or is empty — this
    // is how EngineECU/BrakeECU know to fall back to synthetic generation.
    static std::optional<TelemetryReplay> loadFromCsv(const std::string& path);

    // Row whose time_s is closest to (but not after) the given elapsed time.
    // Loops back to the start once past the end of the lap.
    const TelemetryRow& rowForTime(double elapsed_s) const;

    size_t size() const { return rows_.size(); }
    double lapDuration() const { return rows_.empty() ? 0.0 : rows_.back().time_s; }

private:
    std::vector<TelemetryRow> rows_;
};

} // namespace securecan