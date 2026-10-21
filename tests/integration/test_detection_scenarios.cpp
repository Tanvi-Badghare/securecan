// Detection acceptance tests on whole laps: no false alarms on clean traffic,
// and forged frames injected into a running bus are caught. The "attacks" here
// are plain publishes from the test (sender 200); the real attack module comes
// in Milestone C.

#include <gtest/gtest.h>

#include <chrono>
#include <functional>
#include <memory>
#include <sstream>
#include <thread>
#include <vector>

#include <securecan/bus/SignalCodec.hpp>
#include <securecan/detection/Detector.hpp>
#include <securecan/detection/rules/CrossSignalRule.hpp>
#include <securecan/detection/rules/SignalRangeRule.hpp>
#include <securecan/ecu/BrakeECU.hpp>
#include <securecan/ecu/EngineECU.hpp>
#include <securecan/ecu/SteeringECU.hpp>
#include <securecan/sim/DemoScenario.hpp>
#include <securecan/sim/TableSource.hpp>
#include <securecan/sim/TelemetryReplay.hpp>

using namespace securecan;

namespace {

constexpr TimestampUs kStep = 10'000;
constexpr TimestampUs kSecond = 1'000'000;

CrossSignalConfig demo_cross_config() {
    CrossSignalConfig cfg;
    for (int g = 1; g <= 8; ++g) cfg.rpm_per_kph[static_cast<std::size_t>(g)] = demo_rpm_per_kph(g);
    return cfg;
}

void add_standard_rules(Detector& d, bool gear_check) {
    d.add_rule(std::make_unique<SignalRangeRule>());
    d.add_rule(std::make_unique<CrossSignalRule>(gear_check ? demo_cross_config()
                                                            : CrossSignalConfig{}));
}

/// Hook called after the ECUs have ticked at time `t`; may publish extra frames.
using Attack = std::function<void(Bus&, TimestampUs t)>;

struct Outcome {
    std::vector<Alert> alerts;
    std::uint64_t frames = 0;
    std::uint64_t suppressed = 0;
};

/// Deterministic run of `source` with a detector on the bus.
Outcome run(const StateSource& source, DetectorConfig dcfg, bool gear_check,
            const Attack& attack = nullptr) {
    TimestampUs now = 0;
    Bus bus([&now] { return now; });
    Detector detector(bus, dcfg);  // before the ECUs: destroyed after them
    add_standard_rules(detector, gear_check);

    EngineECU engine(bus, source);
    BrakeECU brake(bus, source);
    SteeringECU steering(bus, source);

    const auto end = static_cast<TimestampUs>(source.duration_s() * 1e6);
    for (TimestampUs t = 0; t <= end; t += kStep) {
        now = t;
        engine.tick_once(t);
        brake.tick_once(t);
        steering.tick_once(t);
        if (attack) attack(bus, t);
    }
    return {detector.alerts(), detector.messages_seen(), detector.alerts_suppressed()};
}

DetectorConfig no_cooldown() {
    DetectorConfig c;
    c.cooldown_us = 0;  // strictest: every alert the rules raise is visible
    return c;
}

std::vector<Alert> only(const std::vector<Alert>& alerts, const std::string& rule) {
    std::vector<Alert> out;
    for (const auto& a : alerts) {
        if (a.rule == rule) out.push_back(a);
    }
    return out;
}

Message forged_engine(double speed_kph, NodeId sender) {
    Message m = encode(EngineSignals{9000.0, 100.0, speed_kph, 7, 0});
    m.sender = sender;
    return m;
}

Message forged_brake_off(NodeId sender) {
    Message m = encode(BrakeSignals{0.0, false, 0});
    m.sender = sender;
    return m;
}

/// All frames of a clean lap, in publish order.
std::vector<Message> clean_frames(const StateSource& source) {
    TimestampUs now = 0;
    Bus bus([&now] { return now; });
    std::vector<Message> frames;
    bus.subscribe([&frames](const Message& m) { frames.push_back(m); });
    EngineECU engine(bus, source);
    BrakeECU brake(bus, source);
    SteeringECU steering(bus, source);
    const auto end = static_cast<TimestampUs>(source.duration_s() * 1e6);
    for (TimestampUs t = 0; t <= end; t += kStep) {
        now = t;
        engine.tick_once(t);
        brake.tick_once(t);
        steering.tick_once(t);
    }
    return frames;
}

}  // namespace

// ----------------------------------------------------------- false positives

TEST(DetectionBaseline, CleanDemoLapRaisesNoAlertsEvenWithoutCooldown) {
    const auto lap = make_demo_scenario();
    const Outcome r = run(*lap, no_cooldown(), true);
    EXPECT_EQ(r.frames, 3u * 1401u);
    EXPECT_EQ(r.alerts.size(), 0u);
}

TEST(DetectionBaseline, ReplayedLapWithDerivedChannelsRaisesNoAlerts) {
    const auto demo = make_demo_scenario();
    std::stringstream csv;
    write_telemetry_csv(*demo, csv, 10.0);
    auto rows = parse_telemetry_csv(csv);
    derive_channels(rows);
    const TableSource replay(rows);

    EXPECT_EQ(run(replay, no_cooldown(), true).alerts.size(), 0u);
    EXPECT_EQ(run(replay, no_cooldown(), false).alerts.size(), 0u);
}

TEST(DetectionBaseline, LiveThreadsOnCleanTrafficRaiseNoAlerts) {
    // Real threads mean real jitter and occasionally out-of-order delivery.
    const auto lap = make_demo_scenario();
    Bus bus;
    Detector detector(bus);
    add_standard_rules(detector, true);
    EngineECU engine(bus, *lap);
    BrakeECU brake(bus, *lap);
    SteeringECU steering(bus, *lap);
    engine.start();
    brake.start();
    steering.start();
    std::this_thread::sleep_for(std::chrono::milliseconds(400));
    engine.stop();
    brake.stop();
    steering.stop();

    EXPECT_GT(detector.messages_seen(), 30u);
    EXPECT_EQ(detector.alert_count(), 0u);
    EXPECT_EQ(detector.rule_errors(), 0u);
}

// -------------------------------------------------------- injected forgeries

TEST(DetectionAttacks, InjectedEngineFramesAreCaughtImmediately) {
    const auto lap = make_demo_scenario();
    const TimestampUs attack_start = 3 * kSecond;
    const Outcome r = run(*lap, DetectorConfig{}, true, [&](Bus& bus, TimestampUs t) {
        if (t >= attack_start && t < attack_start + kSecond) bus.publish(forged_engine(0.0, 200));
    });

    const auto slews = only(r.alerts, "speed_slew");
    ASSERT_FALSE(slews.empty());
    EXPECT_EQ(slews.front().t_us, attack_start);  // detection latency: same frame period
    EXPECT_EQ(slews.front().severity, Severity::Critical);
    // 100 forged frames must not become ~200 alerts: the cooldown caps the storm.
    EXPECT_LE(slews.size(), 11u);
    EXPECT_GT(r.suppressed, 100u);
}

TEST(DetectionAttacks, ForgedBrakeOffDuringHeavyBrakingIsCaught) {
    const auto lap = make_demo_scenario();
    const TimestampUs attack_start = 6'200'000;  // deep in the braking zone (150 bar)
    const Outcome r = run(*lap, DetectorConfig{}, true, [&](Bus& bus, TimestampUs t) {
        if (t >= attack_start && t < 7 * kSecond) bus.publish(forged_brake_off(200));
    });

    const auto slews = only(r.alerts, "brake_pressure_slew");
    ASSERT_FALSE(slews.empty());
    EXPECT_EQ(slews.front().t_us, attack_start);
    EXPECT_EQ(slews.front().id, can_id::BRAKE_STATUS);
}

TEST(DetectionAttacks, ReplayedGenuineFramesAreCaughtWhileTheRealEcuStillTransmits) {
    // Every replayed frame is individually perfect (valid encoding, plausible
    // values). What gives it away is that it contradicts the live frame.
    const auto lap = make_demo_scenario();
    std::vector<Message> recorded;
    for (const Message& m : clean_frames(*lap)) {
        if (m.id == can_id::ENGINE_STATUS && m.timestamp_us >= 2 * kSecond &&
            m.timestamp_us < 3 * kSecond) {
            recorded.push_back(m);
        }
    }
    ASSERT_EQ(recorded.size(), 100u);

    const TimestampUs replay_start = 6'200'000;
    const Outcome r = run(*lap, DetectorConfig{}, true, [&](Bus& bus, TimestampUs t) {
        if (t >= replay_start && t < replay_start + kSecond) {
            Message m = recorded[(t - replay_start) / kStep];
            m.sender = 200;
            bus.publish(m);  // the bus re-stamps it with the current time
        }
    });

    const auto slews = only(r.alerts, "speed_slew");
    ASSERT_FALSE(slews.empty());
    EXPECT_EQ(slews.front().t_us, replay_start);
}

TEST(DetectionAttacks, DetectionNeverDependsOnWhoSentTheFrame) {
    const auto lap = make_demo_scenario();
    const auto attack_as = [&](NodeId sender) {
        return run(*lap, DetectorConfig{}, true, [sender](Bus& bus, TimestampUs t) {
            if (t >= 3 * kSecond && t < 3 * kSecond + 500'000) {
                bus.publish(forged_engine(0.0, sender));
            }
        });
    };
    const Outcome as_attacker = attack_as(node::ATTACKER);
    const Outcome as_engine = attack_as(node::ENGINE);   // a compromised legitimate ECU

    ASSERT_EQ(as_attacker.alerts.size(), as_engine.alerts.size());
    ASSERT_FALSE(as_attacker.alerts.empty());
    for (std::size_t i = 0; i < as_attacker.alerts.size(); ++i) {
        EXPECT_EQ(to_json(as_attacker.alerts[i]), to_json(as_engine.alerts[i]));
    }
}

// ------------------------------------------- what the rules can and cannot see

namespace {

/// Replays a clean lap's frames through a standalone detector, scaling the
/// reported speed by a factor that ramps in and out smoothly (a compromised
/// engine ECU lying a little more each frame, never jumping).
std::vector<Alert> run_with_speed_bias(double depth) {
    const auto lap = make_demo_scenario();
    Detector detector(no_cooldown());
    add_standard_rules(detector, true);

    // Ramp in over 1 s, hold, ramp out over 1.9 s. The ramps are deliberately
    // gentle: the reported speed never changes faster than the slew limits, so
    // only the cross-signal check can see the lie. (An earlier draft unwound
    // the lie in 0.6 s, which made speed "rise" at ~6 g, and the slew rule
    // rightly fired: a lie must stay slow in both directions to stay hidden.)
    const auto factor = [depth](double t) {
        if (t < 2.0 || t > 5.9) return 1.0;
        if (t < 3.0) return 1.0 - depth * (t - 2.0) / 1.0;
        if (t < 4.0) return 1.0 - depth;
        return 1.0 - depth * (5.9 - t) / 1.9;
    };

    for (Message m : clean_frames(*lap)) {
        if (const auto e = decode_engine(m)) {
            EngineSignals s = *e;
            s.speed_kph *= factor(static_cast<double>(m.timestamp_us) * 1e-6);
            const Message forged = encode(s);
            m.data = forged.data;
        }
        detector.process(m);
    }
    return detector.alerts();
}

}  // namespace

TEST(DetectionLimits, ASlowLieOfFivePercentIsNotDetected) {
    // Documented blind spot: a bias smaller than the speed/rpm/gear tolerance
    // (20 %) that creeps in slowly stays under every threshold. Closing this
    // gap takes tighter calibration, a statistical baseline, or authentication.
    EXPECT_EQ(run_with_speed_bias(0.05).size(), 0u);
}

TEST(DetectionLimits, ASlowLieOfFortyPercentIsCaughtByTheCrossSignalCheckNotTheSlewCheck) {
    const auto alerts = run_with_speed_bias(0.40);
    EXPECT_GE(only(alerts, "speed_rpm_gear_mismatch").size(), 1u);
    EXPECT_EQ(only(alerts, "speed_slew").size(), 0u);  // nothing ever jumped
}
