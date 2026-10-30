// The files in examples/ are meant to describe, in data, exactly the attacks that are built in
// code. If they do, running them must give IDENTICAL numbers to the built-in scenarios under
// every defence. That equality is the test: it checks the loader end to end, not just its parsing.

#include <gtest/gtest.h>

#include <string>
#include <vector>

#include <securecan/attack/ScenarioFile.hpp>
#include <securecan/sim/DemoScenario.hpp>

using namespace securecan;

#ifndef SECURECAN_EXAMPLES_DIR
#error "SECURECAN_EXAMPLES_DIR must be defined by tests/CMakeLists.txt"
#endif

namespace {

std::string example(const std::string& file) { return std::string(SECURECAN_EXAMPLES_DIR) + "/" + file; }

const Scenario& builtin(const std::string& name) {
    static const auto all = standard_scenarios();
    for (const Scenario& s : all) {
        if (s.name == name) return s;
    }
    throw std::runtime_error("no built-in scenario " + name);
}

bool same(const RunMetrics& a, const RunMetrics& b) {
    return a.legit_offered == b.legit_offered && a.legit_on_bus == b.legit_on_bus &&
           a.attack_offered == b.attack_offered && a.attack_on_bus == b.attack_on_bus &&
           a.legit_accepted == b.legit_accepted && a.attack_accepted == b.attack_accepted &&
           a.legit_rejected == b.legit_rejected && a.attack_verdicts == b.attack_verdicts &&
           a.alerts == b.alerts && a.false_alarms == b.false_alarms &&
           a.first_alert_us == b.first_alert_us && a.max_speed_error_kph == b.max_speed_error_kph &&
           a.mean_speed_error_kph == b.mean_speed_error_kph &&
           a.max_brake_error_bar == b.max_brake_error_bar && a.peak_bus_demand == b.peak_bus_demand;
}

/// Runs the file's scenario and the built-in one under every standard defence.
void expect_equivalent(const std::string& file, const std::string& builtin_name) {
    const ScenarioSpec spec = load_scenario_file(example(file));
    const auto lap = make_demo_scenario();
    for (const DefenceConfig& d : standard_defences()) {
        const RunMetrics from_file = run_scenario(*lap, spec.scenario, d);
        const RunMetrics from_code = run_scenario(*lap, builtin(builtin_name), d);
        EXPECT_TRUE(same(from_file, from_code)) << file << " differs from built-in '" << builtin_name
                                                << "' under defence " << d.label;
    }
}

}  // namespace

TEST(ScenarioFiles, BaselineMatchesTheBuiltInBaseline) { expect_equivalent("baseline_scenario.json", "baseline"); }
TEST(ScenarioFiles, InjectionMatchesTheBuiltInInjection) { expect_equivalent("attack_scenario.json", "injection"); }
TEST(ScenarioFiles, BlindSpoofMatchesTheBuiltInSpoof) { expect_equivalent("spoof_blind_mac_scenario.json", "spoof_blind_mac"); }
TEST(ScenarioFiles, ReplayMatchesTheBuiltInReplay) { expect_equivalent("replay_scenario.json", "replay"); }
TEST(ScenarioFiles, FloodMatchesTheBuiltInFlood) { expect_equivalent("flood_scenario.json", "flood"); }
TEST(ScenarioFiles, StolenKeyMatchesTheBuiltInStolenKey) { expect_equivalent("stolen_key_scenario.json", "stolen_engine_key"); }
TEST(ScenarioFiles, InsiderLieMatchesTheBuiltInInsiderLie) { expect_equivalent("insider_lie_scenario.json", "insider_lie"); }

TEST(ScenarioFiles, EveryExampleDeclaresADefenceAndLoads) {
    for (const char* f : {"baseline_scenario.json", "attack_scenario.json", "spoof_blind_mac_scenario.json",
                          "replay_scenario.json", "flood_scenario.json", "stolen_key_scenario.json",
                          "insider_lie_scenario.json", "raw_frame_scenario.json"}) {
        const ScenarioSpec spec = load_scenario_file(example(f));
        EXPECT_TRUE(spec.defence.has_value()) << f;
        EXPECT_FALSE(spec.scenario.description.empty()) << f;
    }
}

TEST(ScenarioFiles, ARawUnknownIdFrameIsFlaggedByTheDetectorAndNeverBelieved) {
    const ScenarioSpec spec = load_scenario_file(example("raw_frame_scenario.json"));
    const auto lap = make_demo_scenario();

    DefenceConfig detector;
    detector.label = "detector";
    detector.detector = true;
    const RunMetrics m = run_scenario(*lap, spec.scenario, detector);
    EXPECT_EQ(m.attack_on_bus, 20u);        // 1 s at 50 ms
    EXPECT_EQ(m.attack_accepted, 0u);       // an ID nobody consumes is ignored
    ASSERT_TRUE(m.detection_latency_ms.has_value());
    EXPECT_LE(*m.detection_latency_ms, 10.0);
    EXPECT_EQ(m.false_alarms, 0u);
}
