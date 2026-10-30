#include <gtest/gtest.h>

#include <algorithm>
#include <cmath>
#include <limits>
#include <sstream>
#include <string>

#include <securecan/attack/Scenario.hpp>
#include <securecan/sim/DemoScenario.hpp>

using namespace securecan;

namespace {

Scenario scenario(const std::string& name) {
    for (const Scenario& s : standard_scenarios()) {
        if (s.name == name) return s;
    }
    throw std::runtime_error("no scenario " + name);
}

DefenceConfig defence(const std::string& label) {
    for (const DefenceConfig& d : standard_defences()) {
        if (d.label == label) return d;
    }
    throw std::runtime_error("no defence " + label);
}

}  // namespace

TEST(RunTrace, RecordingDoesNotChangeTheMetrics) {
    const auto lap = make_demo_scenario();
    const Scenario s = scenario("replay");
    const DefenceConfig d = defence("auth/per-id+det");

    RunTrace trace;
    const RunMetrics with = run_scenario(*lap, s, d, 1, &trace);
    const RunMetrics without = run_scenario(*lap, s, d, 1, nullptr);

    std::ostringstream a, b;
    write_matrix_csv({with}, a);
    write_matrix_csv({without}, b);
    EXPECT_EQ(a.str(), b.str());
}

TEST(RunTrace, HasOnePointPerStepAndTheTrueValuesMatchTheSource) {
    const auto lap = make_demo_scenario();
    RunTrace trace;
    (void)run_scenario(*lap, scenario("injection"), defence("none"), 1, &trace);

    ASSERT_EQ(trace.points.size(), 1401u);
    for (std::size_t i = 0; i < trace.points.size(); ++i) {
        const TracePoint& p = trace.points[i];
        EXPECT_NEAR(p.t_s, static_cast<double>(i) * 0.01, 1e-9);
        const VehicleState truth = lap->at(p.t_s);
        EXPECT_EQ(p.true_speed_kph, truth.speed_kph);
        EXPECT_EQ(p.true_pressure_bar, truth.brake_pressure_bar);
    }
}

TEST(RunTrace, TheAttackWindowFlagMatchesTheScenario) {
    const auto lap = make_demo_scenario();
    RunTrace trace;
    (void)run_scenario(*lap, scenario("injection"), defence("none"), 1, &trace);  // 3.0 s to 4.0 s

    std::size_t flagged = 0;
    for (const TracePoint& p : trace.points) {
        const bool expected = p.t_s >= 3.0 - 1e-9 && p.t_s < 4.0 - 1e-9;
        EXPECT_EQ(p.in_attack_window, expected);
        if (p.in_attack_window) ++flagged;
    }
    EXPECT_EQ(flagged, 100u);

    RunTrace baseline;
    (void)run_scenario(*lap, scenario("baseline"), defence("none"), 1, &baseline);
    for (const TracePoint& p : baseline.points) EXPECT_FALSE(p.in_attack_window);
}

TEST(RunTrace, KeepsEveryFrameAndEveryAlert) {
    const auto lap = make_demo_scenario();
    RunTrace trace;
    const RunMetrics m = run_scenario(*lap, scenario("injection"), defence("detector"), 1, &trace);
    EXPECT_EQ(trace.frames.size(), m.legit_on_bus + m.attack_on_bus);
    EXPECT_EQ(trace.alerts.size(), m.alerts);
    EXPECT_GT(trace.alerts.size(), 0u);

    RunTrace no_detector;
    (void)run_scenario(*lap, scenario("injection"), defence("none"), 1, &no_detector);
    EXPECT_TRUE(no_detector.alerts.empty());
}

TEST(RunTrace, ADeceivedConsumerDiffersFromTheTruthAndADefendedOneDoesNot) {
    const auto lap = make_demo_scenario();
    const auto worst = [&](const std::string& def) {
        RunTrace trace;
        (void)run_scenario(*lap, scenario("replay"), defence(def), 1, &trace);
        double w = 0.0;
        for (const TracePoint& p : trace.points) {
            if (p.in_attack_window) w = std::max(w, std::fabs(p.believed_speed_kph - p.true_speed_kph));
        }
        return w;
    };
    EXPECT_GT(worst("none"), 50.0);        // believes the replayed speeds
    EXPECT_LT(worst("auth/per-id"), 0.01); // only quantisation: it ignored every replayed frame
}

TEST(RunTrace, FileStemIsSafeForAnyFileSystem) {
    EXPECT_EQ(trace_file_stem("replay", "auth/per-id+det"), "trace_replay_auth_per-id_det");
    EXPECT_EQ(trace_file_stem("a b", "c:d"), "trace_a_b_c_d");
}

TEST(RunTrace, CsvLeavesCellsEmptyBeforeTheFirstAcceptedFrame) {
    RunTrace t;
    const double nan = std::numeric_limits<double>::quiet_NaN();
    t.points.push_back({0.0, 100.0, nan, 0.0, nan, false});
    t.points.push_back({0.01, 101.5, 101.5, 12.0, 12.0, true});
    std::ostringstream out;
    write_trace_csv(t, out);
    EXPECT_EQ(out.str(),
              "t_s,true_speed_kph,believed_speed_kph,true_pressure_bar,believed_pressure_bar,in_attack\n"
              "0.00,100.00,,0.00,,0\n"
              "0.01,101.50,101.50,12.00,12.00,1\n");
}
