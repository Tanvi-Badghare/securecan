#pragma once

#include <optional>
#include <stdexcept>
#include <string>
#include <string_view>

#include <securecan/attack/Scenario.hpp>

namespace securecan {

/// A problem in a scenario file. The message names the exact place: "attacks[1].frame.gear: ..."
class ScenarioError : public std::runtime_error {
public:
    using std::runtime_error::runtime_error;
};

struct ScenarioSpec {
    Scenario scenario;
    std::optional<DefenceConfig> defence;  ///< set when the file names a defence
};

/// Reads a scenario from JSON text. Unknown keys are an error (a misspelt key must not be
/// silently ignored). Throws ScenarioError for a bad value, or json::ParseError for malformed JSON.
///
/// {
///   "name": "injection_demo",
///   "description": "forged engine speed",
///   "defence": { "label": "auth/per-id", "authenticate": true, "per_id_keys": true, "detector": false },
///   "attack_window_s": [3.0, 4.0],          // optional; default: span of the attacks
///   "sniff": false,                         // optional; default: true if any attack needs it
///   "attacks": [
///     { "type": "injection", "start_s": 3.0, "end_s": 4.0, "period_ms": 10,
///       "frame": { "signal": "ENGINE_STATUS", "rpm": 9000, "throttle_pct": 100, "speed_kph": 0, "gear": 7 },
///       "auth": "none" | "blind_mac" | "stolen_key", "stolen_key_from": "ENGINE_STATUS",
///       "counter_lead": 2, "seed": 1 },
///     { "type": "replay", "id": "ENGINE_STATUS", "record_s": [2.0, 3.0], "replay_start_s": 6.2 },
///     { "type": "flood", "start_s": 6.0, "end_s": 8.0, "id": 0, "frames_per_step": 100 }
///   ],
///   "insider_lie": { "speed_scale": 0.6, "start_s": 2.0, "full_s": 3.0, "release_s": 4.0, "end_s": 5.9 }
/// }
///
/// A frame is either {"signal": ENGINE_STATUS|BRAKE_STATUS|STEERING_STATUS, <signal fields>}
/// or a raw frame {"raw": {"id": "0x123", "data": "DE AD BE EF"}}.
[[nodiscard]] ScenarioSpec parse_scenario(std::string_view json_text);

/// parse_scenario on a file's contents. Both kinds of problem come back as ScenarioError with the
/// file name in front (JSON errors keep their line and column). Throws std::runtime_error if the
/// file cannot be read.
[[nodiscard]] ScenarioSpec load_scenario_file(const std::string& path);

}  // namespace securecan
