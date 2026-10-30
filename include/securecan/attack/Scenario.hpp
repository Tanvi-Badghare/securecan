#pragma once

#include <array>
#include <cstdint>
#include <functional>
#include <cmath>
#include <iosfwd>
#include <memory>
#include <optional>
#include <string>
#include <vector>

#include <securecan/attack/AttackerNode.hpp>
#include <securecan/detection/Alert.hpp>
#include <securecan/security/Authenticator.hpp>
#include <securecan/security/KeyProvider.hpp>
#include <securecan/sim/StateSource.hpp>

namespace securecan {

/// Which defences are switched on for a run.
struct DefenceConfig {
    std::string label = "none";
    bool authenticate = false;   ///< ECUs sign, the consumer verifies (MAC + freshness counter)
    bool per_id_keys = true;     ///< a distinct key per CAN ID (false: one key shared by all IDs)
    bool detector = false;       ///< SignalRangeRule + CrossSignalRule listening on the bus
};

/// What a scenario may use to build its attacks. `keys` is the ground-truth key
/// set: a scenario decides which of those keys the attacker has stolen.
struct AttackContext {
    std::shared_ptr<const KeyProvider> keys;
    std::uint64_t seed = 1;
};

struct Scenario {
    std::string name;
    std::string description;
    TimestampUs attack_start_us = 0;   ///< ground truth: when the misbehaviour begins
    TimestampUs attack_end_us = 0;
    bool sniffs = false;               ///< the attacker records bus traffic from the start
    std::function<std::vector<std::unique_ptr<Attack>>(const AttackContext&)> make_attacks;
    /// Insider: makes the engine ECU itself REPORT something other than the truth
    /// (its frames are genuine and correctly signed).
    std::function<VehicleState(const VehicleState&)> engine_lie;

    [[nodiscard]] bool has_attack() const { return static_cast<bool>(make_attacks) || static_cast<bool>(engine_lie); }
};

/// Everything measured in one run. "attack frame" means a frame transmitted by
/// the AttackerNode (ground truth); the receivers never knew that.
struct RunMetrics {
    std::string scenario;
    std::string defence;

    // Bus traffic
    std::uint64_t legit_offered = 0;     ///< frames ECUs tried to send (after signing)
    std::uint64_t legit_on_bus = 0;      ///< of those, how many won arbitration
    std::uint64_t attack_offered = 0;
    std::uint64_t attack_on_bus = 0;

    // What the consumer (the thing that acts on the data) accepted
    std::uint64_t legit_accepted = 0;
    std::uint64_t attack_accepted = 0;   ///< FORGERIES the consumer believed
    std::uint64_t legit_rejected = 0;    ///< genuine frames wrongly refused (false rejects)
    std::array<std::uint64_t, kVerdictCount> attack_verdicts{};  ///< how attack frames were judged

    // Detection
    std::size_t alerts = 0;
    std::size_t false_alarms = 0;        ///< alerts before the attack began (all alerts if none)
    std::optional<TimestampUs> first_alert_us;  ///< first alert at or after the attack began
    std::optional<double> detection_latency_ms;

    // Consequence: how wrong the consumer's picture of the car was during the attack
    double max_speed_error_kph = 0.0;
    double mean_speed_error_kph = 0.0;
    double max_brake_error_bar = 0.0;

    double peak_bus_demand = 0.0;        ///< worst window: offered bits / capacity (> 1 = overloaded)

    [[nodiscard]] std::uint64_t legit_lost_to_load() const { return legit_offered - legit_on_bus; }
    [[nodiscard]] std::uint64_t attack_rejected() const { return attack_on_bus - attack_accepted; }
};

/// One simulation step as the consumer saw it. `believed_*` are NaN until the consumer has
/// accepted its first frame of that kind.
struct TracePoint {
    double t_s = 0.0;
    double true_speed_kph = 0.0;
    double believed_speed_kph = 0.0;
    double true_pressure_bar = 0.0;
    double believed_pressure_bar = 0.0;
    bool in_attack_window = false;
};

/// Optional recording of a run, for plotting and debugging. Costs memory (every frame is kept).
struct RunTrace {
    std::vector<TracePoint> points;   ///< one per 10 ms step
    std::vector<Message> frames;      ///< every frame that reached the bus, in order
    std::vector<Alert> alerts;        ///< what the detector raised (empty if it was off)
};

/// One deterministic experiment: manual clock, no threads, fixed seed. Running it
/// twice gives identical numbers. The source is replayed as ground truth.
/// If `trace` is given it is filled in; the metrics are identical either way.
[[nodiscard]] RunMetrics run_scenario(const StateSource& source, const Scenario& scenario,
                                      const DefenceConfig& defence, std::uint64_t seed = 1,
                                      RunTrace* trace = nullptr);

/// "trace_<scenario>_<defence>" with every character that is unsafe in a file name replaced by '_'.
[[nodiscard]] std::string trace_file_stem(const std::string& scenario, const std::string& defence);

/// CSV of a trace: t_s,true_speed_kph,believed_speed_kph,true_pressure_bar,believed_pressure_bar,in_attack
/// (an empty cell means "nothing accepted yet").
void write_trace_csv(const RunTrace& trace, std::ostream& out);

/// baseline, injection, spoof (blind MAC), replay, flood, stolen key (cross-ID), insider lie.
[[nodiscard]] std::vector<Scenario> standard_scenarios();
/// none, detector only, auth (shared key), auth (per-ID keys), auth (per-ID) + detector.
[[nodiscard]] std::vector<DefenceConfig> standard_defences();

[[nodiscard]] std::vector<RunMetrics> run_matrix(const StateSource& source, std::uint64_t seed = 1);

void write_matrix_csv(const std::vector<RunMetrics>& rows, std::ostream& out);
[[nodiscard]] std::string format_matrix_table(const std::vector<RunMetrics>& rows);

}  // namespace securecan
