// Milestone C acceptance tests. Each test states a claim a reviewer would ask about
// ("does authentication stop replay?", "what does it NOT stop?") and checks it on the
// whole demo lap, with the bus-load model on, under every defence. The scenario runner
// is deterministic, so the numbers here are exact, not statistical.

#include <gtest/gtest.h>

#include <algorithm>
#include <map>
#include <sstream>
#include <stdexcept>
#include <string>
#include <string_view>
#include <vector>

#include <securecan/attack/Scenario.hpp>
#include <securecan/sim/DemoScenario.hpp>

using namespace securecan;

namespace {

// Each ctest test runs in its own process, so a shared full matrix would be rebuilt (35 runs)
// by EVERY test. Instead each test runs only the cells it asks for, once per process.
const RunMetrics& cell(std::string_view scenario, std::string_view defence) {
    static const auto lap = make_demo_scenario();
    static const auto scenarios = standard_scenarios();
    static const auto defences = standard_defences();
    static std::map<std::pair<std::string, std::string>, RunMetrics> cache;

    const auto key = std::make_pair(std::string(scenario), std::string(defence));
    const auto hit = cache.find(key);
    if (hit != cache.end()) return hit->second;

    const auto s = std::find_if(scenarios.begin(), scenarios.end(),
                                [&](const Scenario& x) { return x.name == scenario; });
    const auto d = std::find_if(defences.begin(), defences.end(),
                                [&](const DefenceConfig& x) { return x.label == defence; });
    if (s == scenarios.end() || d == defences.end()) {
        throw std::runtime_error("no such cell: " + key.first + " / " + key.second);
    }
    return cache.emplace(key, run_scenario(*lap, *s, *d)).first->second;
}

std::uint64_t verdicts(const RunMetrics& m, Verdict v) {
    return m.attack_verdicts[static_cast<std::size_t>(v)];
}

std::uint64_t all_verdicts(const RunMetrics& m) {
    std::uint64_t n = 0;
    for (const auto c : m.attack_verdicts) n += c;
    return n;
}

const std::vector<std::string> kAllDefences = {"none", "detector", "auth/shared", "auth/per-id",
                                               "auth/per-id+det"};

}  // namespace

TEST(AttackMatrix, FullMatrixIsCompleteConsistentAndExportable) {
    const auto lap = make_demo_scenario();
    const auto rows = run_matrix(*lap);

    // Complete: every scenario under every defence.
    EXPECT_EQ(rows.size(), standard_scenarios().size() * standard_defences().size());

    // Consistent bookkeeping.
    for (const RunMetrics& m : rows) {
        EXPECT_LE(m.attack_on_bus, m.attack_offered);
        EXPECT_LE(m.legit_on_bus, m.legit_offered);
        EXPECT_LE(m.attack_accepted, m.attack_on_bus);
    }
    // With authentication every attack frame that was not accepted has exactly one verdict.
    for (const RunMetrics& m : rows) {
        if (m.defence.rfind("auth", 0) != 0) continue;
        EXPECT_EQ(m.attack_accepted + all_verdicts(m), m.attack_on_bus);
    }

    // Exportable: one CSV row per run plus a header, and a readable table.
    std::ostringstream csv;
    write_matrix_csv(rows, csv);
    const std::string text = csv.str();
    EXPECT_EQ(std::count(text.begin(), text.end(), '\n'), static_cast<long>(rows.size()) + 1);
    EXPECT_NE(text.find("scenario,defence,legit_offered"), std::string::npos);
    EXPECT_NE(format_matrix_table(rows).find("injection"), std::string::npos);
}

TEST(AttackMatrix, IsDeterministic) {
    // The runner is single-threaded on a manual clock, so identical inputs give identical
    // numbers. Checked on the most stateful scenarios (counters, sniffing, detector).
    const auto lap = make_demo_scenario();
    const auto scenarios = standard_scenarios();
    const auto defences = standard_defences();
    for (const char* name : {"replay", "stolen_engine_key", "insider_lie"}) {
        const auto s = std::find_if(scenarios.begin(), scenarios.end(),
                                    [&](const Scenario& x) { return x.name == name; });
        ASSERT_TRUE(s != scenarios.end());
        std::ostringstream a, b;
        write_matrix_csv({run_scenario(*lap, *s, defences.back())}, a);
        write_matrix_csv({run_scenario(*lap, *s, defences.back())}, b);
        EXPECT_EQ(a.str(), b.str());
    }
}

// ------------------------------------------------------------- baseline

TEST(AttackBaseline, NothingIsRejectedLostOrFlaggedWhenThereIsNoAttack) {
    for (const std::string& d : kAllDefences) {
        const RunMetrics& m = cell("baseline", d);
        EXPECT_EQ(m.attack_on_bus, 0u);
        EXPECT_EQ(m.legit_rejected, 0u);         // authentication costs no genuine frames
        EXPECT_EQ(m.legit_lost_to_load(), 0u);   // and the bigger secured frames still fit
        EXPECT_EQ(m.false_alarms, 0u);           // the detector stays quiet on clean traffic
        EXPECT_EQ(m.legit_accepted, m.legit_on_bus);
        EXPECT_LT(m.peak_bus_demand, 0.5);
    }
}

TEST(AttackBaseline, SecuredFramesCostMoreBusTimeButStayFarFromTheLimit) {
    const double plain = cell("baseline", "none").peak_bus_demand;
    const double secured = cell("baseline", "auth/per-id").peak_bus_demand;
    EXPECT_GT(secured, plain);
    // Per 10 ms window: engine 8 data bytes, brake and steering 4 each.
    EXPECT_NEAR(plain, (111.0 + 79.0 + 79.0) / 5000.0, 1e-9);
    EXPECT_NEAR(secured, (175.0 + 143.0 + 143.0) / 5000.0, 1e-9);  // each frame + 8-byte trailer
}

// ------------------------------------------------------------ injection

TEST(AttackInjection, WithoutDefencesTheConsumerBelievesTheForgeries) {
    const RunMetrics& m = cell("injection", "none");
    EXPECT_EQ(m.attack_on_bus, 100u);
    EXPECT_EQ(m.attack_accepted, 100u);
    EXPECT_GT(m.max_speed_error_kph, 200.0);  // it thinks the car is nearly stationary at ~270 km/h
}

TEST(AttackInjection, TheDetectorSeesItImmediatelyButCannotStopIt) {
    const RunMetrics& m = cell("injection", "detector");
    ASSERT_TRUE(m.detection_latency_ms.has_value());
    EXPECT_LE(*m.detection_latency_ms, 10.0);       // within one frame period
    EXPECT_EQ(m.false_alarms, 0u);
    EXPECT_EQ(m.attack_accepted, 100u);             // detection is not prevention
    EXPECT_GT(m.max_speed_error_kph, 200.0);
}

TEST(AttackInjection, AuthenticationRejectsEveryUnsignedForgery) {
    for (const std::string d : {"auth/shared", "auth/per-id", "auth/per-id+det"}) {
        const RunMetrics& m = cell("injection", d);
        EXPECT_EQ(m.attack_accepted, 0u);
        EXPECT_EQ(verdicts(m, Verdict::Unsigned), 100u);
        EXPECT_EQ(m.legit_rejected, 0u);
        EXPECT_LT(m.max_speed_error_kph, 5.0);  // the consumer's picture of the car stays right
    }
}

// -------------------------------------------------------------- spoofing

TEST(AttackSpoof, ABlindMacIsAlwaysCaughtAndTheBrakePictureStaysCorrect) {
    for (const std::string d : {"auth/shared", "auth/per-id", "auth/per-id+det"}) {
        const RunMetrics& m = cell("spoof_blind_mac", d);
        EXPECT_EQ(m.attack_on_bus, 80u);
        EXPECT_EQ(m.attack_accepted, 0u);
        EXPECT_EQ(verdicts(m, Verdict::BadMac), 80u);
        EXPECT_LT(m.max_brake_error_bar, 15.0);
        EXPECT_EQ(m.legit_rejected, 0u);
    }
    const RunMetrics& open = cell("spoof_blind_mac", "none");
    EXPECT_EQ(open.attack_accepted, 80u);
    EXPECT_GT(open.max_brake_error_bar, 100.0);  // 'brakes off' at 150 bar: the dangerous lie
}

// ---------------------------------------------------------------- replay

TEST(AttackReplay, ValidMacsDoNotHelpBecauseTheCountersAreOld) {
    for (const std::string d : {"auth/shared", "auth/per-id", "auth/per-id+det"}) {
        const RunMetrics& m = cell("replay", d);
        EXPECT_EQ(m.attack_on_bus, 100u);
        EXPECT_EQ(m.attack_accepted, 0u);
        EXPECT_EQ(verdicts(m, Verdict::Replay), 100u);  // not BadMac: every tag was genuinely valid
        EXPECT_EQ(verdicts(m, Verdict::BadMac), 0u);
        EXPECT_EQ(m.legit_rejected, 0u);
    }
}

TEST(AttackReplay, WithoutFreshnessTheReplayedFramesAreBelievedAndMisleading) {
    const RunMetrics& m = cell("replay", "none");
    EXPECT_EQ(m.attack_accepted, 100u);
    EXPECT_GT(m.max_speed_error_kph, 20.0);
}

TEST(AttackReplay, TheDetectorAlsoCatchesItWhileTheRealEcuStillTransmits) {
    const RunMetrics& m = cell("replay", "detector");
    ASSERT_TRUE(m.detection_latency_ms.has_value());
    EXPECT_LE(*m.detection_latency_ms, 10.0);
}

// ----------------------------------------------------------------- flood

TEST(AttackFlood, StarvesGenuineTrafficUnderEveryDefence) {
    // The flood frames are all rejected or ignored, but the bus time is gone.
    for (const std::string& d : kAllDefences) {
        const RunMetrics& m = cell("flood", d);
        EXPECT_EQ(m.legit_lost_to_load(), 600u);   // every genuine frame in the 2 s window
        EXPECT_EQ(m.attack_on_bus, 9000u);          // 45 flood frames win the bus each 10 ms
        EXPECT_EQ(m.attack_accepted, 0u);           // nobody ever believes a flood frame
        EXPECT_GT(m.peak_bus_demand, 2.0);
        EXPECT_GT(m.max_speed_error_kph, 100.0);    // the consumer is stuck on stale speed
    }
}

TEST(AttackFlood, AuthenticationDoesNotRestoreAvailability) {
    EXPECT_EQ(cell("flood", "auth/per-id").legit_lost_to_load(),
              cell("flood", "none").legit_lost_to_load());
    EXPECT_GE(cell("flood", "auth/per-id").max_speed_error_kph,
              cell("flood", "none").max_speed_error_kph - 1.0);
}

TEST(AttackFlood, TheDetectorAtLeastNoticesAtOnce) {
    const RunMetrics& m = cell("flood", "detector");
    ASSERT_TRUE(m.detection_latency_ms.has_value());
    EXPECT_LE(*m.detection_latency_ms, 10.0);
}

// ----------------------------------------------------------- stolen key

TEST(AttackStolenKey, PerIdKeysContainTheTheft) {
    for (const std::string d : {"auth/per-id", "auth/per-id+det"}) {
        const RunMetrics& m = cell("stolen_engine_key", d);
        EXPECT_EQ(m.attack_on_bus, 80u);
        EXPECT_EQ(m.attack_accepted, 0u);
        EXPECT_EQ(verdicts(m, Verdict::BadMac), 80u);  // the engine key is useless for brake frames
        EXPECT_EQ(m.legit_rejected, 0u);
    }
}

TEST(AttackStolenKey, ASharedKeyLetsOneStolenKeyForgeAnyIdAndLockTheRealSenderOut) {
    const RunMetrics& m = cell("stolen_engine_key", "auth/shared");
    EXPECT_EQ(m.attack_accepted, 80u);       // every forgery believed
    EXPECT_GT(m.max_brake_error_bar, 100.0); // 'brakes off' during 150 bar braking
    // The forger won the counter race: the genuine brake ECU's frames now look old.
    EXPECT_GT(m.legit_rejected, 0u);
}

// ---------------------------------------------------------- insider lie

TEST(AttackInsider, AuthenticationCannotHelpWhenTheSignerItselfLies) {
    const RunMetrics& open = cell("insider_lie", "none");
    for (const std::string d : {"auth/shared", "auth/per-id", "auth/per-id+det"}) {
        const RunMetrics& m = cell("insider_lie", d);
        EXPECT_EQ(m.legit_rejected, 0u);  // every frame is genuine and correctly signed
        EXPECT_NEAR(m.max_speed_error_kph, open.max_speed_error_kph, 1.0);
        EXPECT_GT(m.max_speed_error_kph, 80.0);
    }
}

TEST(AttackInsider, OnlyPhysicsChecksSeeItAndOnlyOnceTheLieIsLargeEnough) {
    const RunMetrics& m = cell("insider_lie", "detector");
    ASSERT_TRUE(m.detection_latency_ms.has_value());
    EXPECT_GT(*m.detection_latency_ms, 300.0);   // not instant: the lie starts small and slow
    EXPECT_EQ(m.false_alarms, 0u);
    EXPECT_GT(m.max_speed_error_kph, 80.0);       // it is flagged, but not prevented
}

// --------------------------------------------------- the summary claim

TEST(AttackSummary, NoSingleDefenceCoversEveryAttack) {
    // For each attack, find the defences that stop the consumer believing it (or, for flood,
    // keep genuine traffic flowing). The point of the project, as an executable statement.
    const auto stopped = [](const RunMetrics& m) {
        return m.attack_accepted == 0 && m.legit_lost_to_load() == 0 && m.max_speed_error_kph < 15.0 &&
               m.max_brake_error_bar < 15.0;
    };
    EXPECT_FALSE(stopped(cell("injection", "none")));
    EXPECT_TRUE(stopped(cell("injection", "auth/per-id")));
    EXPECT_TRUE(stopped(cell("replay", "auth/per-id")));
    EXPECT_TRUE(stopped(cell("spoof_blind_mac", "auth/per-id")));
    EXPECT_TRUE(stopped(cell("stolen_engine_key", "auth/per-id")));
    EXPECT_FALSE(stopped(cell("stolen_engine_key", "auth/shared")));
    EXPECT_FALSE(stopped(cell("flood", "auth/per-id+det")));        // availability is not restored
    EXPECT_FALSE(stopped(cell("insider_lie", "auth/per-id+det")));  // flagged, not prevented
}
