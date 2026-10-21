#include <gtest/gtest.h>

#include <string>
#include <vector>

#include <securecan/bus/SignalCodec.hpp>
#include <securecan/detection/rules/SignalRangeRule.hpp>

using namespace securecan;

namespace {

constexpr TimestampUs kPeriod = 10'000;  // 10 ms

Message engine(TimestampUs t, double speed, double rpm = 9000.0, double throttle = 50.0) {
    Message m = encode(EngineSignals{rpm, throttle, speed, 5, 0});
    m.timestamp_us = t;
    return m;
}
Message brake(TimestampUs t, double bar) {
    Message m = encode(BrakeSignals{bar, bar > 0.0, 0});
    m.timestamp_us = t;
    return m;
}
Message steering(TimestampUs t, double deg) {
    Message m = encode(SteeringSignals{deg, 0});
    m.timestamp_us = t;
    return m;
}

/// Feeds frames and returns every alert raised.
std::vector<Alert> run(SignalRangeRule& rule, const std::vector<Message>& frames) {
    std::vector<Alert> out;
    for (const auto& f : frames) rule.on_message(f, out);
    return out;
}

bool has_rule(const std::vector<Alert>& alerts, const std::string& name) {
    for (const auto& a : alerts) {
        if (a.rule == name) return true;
    }
    return false;
}

}  // namespace

// ------------------------------------------------------------- clean data

TEST(SignalRangeRule, SmoothTrafficRaisesNothing) {
    SignalRangeRule rule;
    std::vector<Message> frames;
    for (int i = 0; i < 200; ++i) {
        const TimestampUs t = static_cast<TimestampUs>(i) * kPeriod;
        frames.push_back(engine(t, 100.0 + 0.5 * i, 8000.0 + 10.0 * i, 40.0));
        frames.push_back(brake(t, 0.0));
        frames.push_back(steering(t, 0.1 * i));
    }
    EXPECT_TRUE(run(rule, frames).empty());
}

TEST(SignalRangeRule, FirstFrameOfASignalNeverAlerts) {
    SignalRangeRule rule;
    EXPECT_TRUE(run(rule, {engine(0, 399.0, 15000.0, 100.0)}).empty());
}

// ------------------------------------------------------------ speed slews

TEST(SignalRangeRule, SpeedJumpUpIsCriticalAndNamesTheNumbers) {
    SignalRangeRule rule;
    const auto alerts = run(rule, {engine(0, 100.0), engine(kPeriod, 200.0)});
    ASSERT_EQ(alerts.size(), 1u);
    EXPECT_EQ(alerts[0].rule, "speed_slew");
    EXPECT_EQ(alerts[0].severity, Severity::Critical);
    EXPECT_EQ(alerts[0].id, can_id::ENGINE_STATUS);
    EXPECT_EQ(alerts[0].t_us, kPeriod);
    EXPECT_NE(alerts[0].detail.find("rose"), std::string::npos);
    EXPECT_NE(alerts[0].detail.find("100.0 km/h"), std::string::npos);
}

TEST(SignalRangeRule, SpeedDropIsCaughtAndUsesTheBrakingLimit) {
    SignalRangeRule rule;
    // 2 km/h in 10 ms = 200 km/h/s: under the 212 km/h/s braking limit, over the 106 acceleration limit.
    EXPECT_TRUE(run(rule, {engine(0, 100.0), engine(kPeriod, 98.0)}).empty());
    rule.reset();
    EXPECT_TRUE(has_rule(run(rule, {engine(0, 100.0), engine(kPeriod, 100.0 + 2.0)}), "speed_slew"));
    rule.reset();
    const auto alerts = run(rule, {engine(0, 300.0), engine(kPeriod, 200.0)});
    ASSERT_EQ(alerts.size(), 1u);
    EXPECT_NE(alerts[0].detail.find("fell"), std::string::npos);
}

TEST(SignalRangeRule, AccelerationLimitBoundary) {
    SignalRangeRule rule;
    EXPECT_TRUE(run(rule, {engine(0, 100.0), engine(kPeriod, 101.0)}).empty());  // 100 km/h/s
    rule.reset();
    EXPECT_FALSE(run(rule, {engine(0, 100.0), engine(kPeriod, 101.2)}).empty()); // 120 km/h/s
}

// ----------------------------------------------------------- other signals

TEST(SignalRangeRule, RpmThrottleBrakeAndSteeringSlews) {
    {
        SignalRangeRule r;  // rpm: 800 in 10 ms is a gear change, 1500 is not
        EXPECT_TRUE(run(r, {engine(0, 100, 9000), engine(kPeriod, 100, 9800)}).empty());
        r.reset();
        EXPECT_TRUE(has_rule(run(r, {engine(0, 100, 9000), engine(kPeriod, 100, 10500)}), "rpm_slew"));
    }
    {
        SignalRangeRule r;
        EXPECT_TRUE(run(r, {engine(0, 100, 9000, 0.0), engine(kPeriod, 100, 9000, 40.0)}).empty());
        r.reset();
        EXPECT_TRUE(has_rule(run(r, {engine(0, 100, 9000, 0.0), engine(kPeriod, 100, 9000, 60.0)}),
                             "throttle_slew"));
    }
    {
        SignalRangeRule r;
        EXPECT_TRUE(run(r, {brake(0, 0.0), brake(kPeriod, 40.0)}).empty());
        r.reset();
        const auto alerts = run(r, {brake(0, 0.0), brake(kPeriod, 60.0)});
        ASSERT_EQ(alerts.size(), 1u);
        EXPECT_EQ(alerts[0].rule, "brake_pressure_slew");
        EXPECT_EQ(alerts[0].id, can_id::BRAKE_STATUS);
    }
    {
        SignalRangeRule r;
        EXPECT_TRUE(run(r, {steering(0, 0.0), steering(kPeriod, 10.0)}).empty());
        r.reset();
        EXPECT_TRUE(has_rule(run(r, {steering(0, 0.0), steering(kPeriod, 20.0)}), "steering_slew"));
    }
}

TEST(SignalRangeRule, SignalsOfDifferentIdsAreTrackedIndependently) {
    SignalRangeRule rule;
    // A brake-pressure jump must not be compared against engine values, or vice versa.
    const auto alerts = run(rule, {engine(0, 100.0), brake(1000, 0.0), engine(kPeriod, 100.2),
                                   brake(kPeriod + 1000, 30.0)});
    EXPECT_TRUE(alerts.empty());
}

// ---------------------------------------------------------- timing corner cases

TEST(SignalRangeRule, TwoFramesAtTheSameInstantWithDifferentValuesAreSuspicious) {
    SignalRangeRule rule;
    // What an injected duplicate looks like: same ID, same moment, different value.
    const auto alerts = run(rule, {engine(kPeriod, 100.0), engine(kPeriod, 100.5)});
    EXPECT_TRUE(has_rule(alerts, "speed_slew"));  // dt is floored at 1 ms, not skipped
}

TEST(SignalRangeRule, LateArrivingFrameIsIgnoredAndKeepsTheNewerState) {
    SignalRangeRule rule;
    const auto alerts = run(rule, {engine(0, 100.0), engine(2 * kPeriod, 100.2),
                                   engine(kPeriod, 400.0),            // late and absurd: ignored
                                   engine(3 * kPeriod, 100.4)});      // compared with 100.2, not 400
    EXPECT_TRUE(alerts.empty());
}

// ------------------------------------------------------ malformed / unknown

TEST(SignalRangeRule, KnownIdWithIllegalContentIsMalformed) {
    SignalRangeRule rule;
    Message bad_gear = engine(0, 100.0);
    bad_gear.data[3] = 99;
    Message bad_dlc = engine(kPeriod, 100.0);
    bad_dlc.dlc = 4;
    Message bad_flag = brake(2 * kPeriod, 10.0);
    bad_flag.data[2] = 7;
    Message bad_steer = steering(3 * kPeriod, 0.0);
    bad_steer.data[0] = 0x8D;  // 2701 = beyond +-270.0 deg
    bad_steer.data[1] = 0x0A;

    const auto alerts = run(rule, {bad_gear, bad_dlc, bad_flag, bad_steer});
    ASSERT_EQ(alerts.size(), 4u);
    for (const auto& a : alerts) {
        EXPECT_EQ(a.rule, "malformed_frame");
        EXPECT_EQ(a.severity, Severity::Warning);
    }
}

TEST(SignalRangeRule, MalformedFramesDoNotDisturbTheRateState) {
    SignalRangeRule rule;
    Message bad = engine(kPeriod, 100.0);
    bad.data[3] = 99;
    const auto alerts = run(rule, {engine(0, 100.0), bad, engine(2 * kPeriod, 100.2)});
    ASSERT_EQ(alerts.size(), 1u);
    EXPECT_EQ(alerts[0].rule, "malformed_frame");
}

TEST(SignalRangeRule, UnknownIdIsFlaggedUnlessDisabled) {
    Message m;
    m.id = 0x7AB;
    m.dlc = 2;
    m.timestamp_us = 123;

    SignalRangeRule rule;
    const auto alerts = run(rule, {m});
    ASSERT_EQ(alerts.size(), 1u);
    EXPECT_EQ(alerts[0].rule, "unknown_id");
    EXPECT_EQ(alerts[0].id, 0x7ABu);
    EXPECT_NE(alerts[0].detail.find("0x7AB"), std::string::npos);

    SignalRangeConfig cfg;
    cfg.flag_unknown_ids = false;
    SignalRangeRule quiet(cfg);
    EXPECT_TRUE(run(quiet, {m}).empty());
}

TEST(SignalRangeRule, MalformedReportingCanBeDisabled) {
    SignalRangeConfig cfg;
    cfg.flag_malformed = false;
    SignalRangeRule rule(cfg);
    Message bad = engine(0, 100.0);
    bad.data[3] = 99;
    EXPECT_TRUE(run(rule, {bad}).empty());
}

// ---------------------------------------------------------------- misc

TEST(SignalRangeRule, ResetForgetsHistory) {
    SignalRangeRule rule;
    run(rule, {engine(0, 100.0)});
    rule.reset();
    EXPECT_TRUE(run(rule, {engine(kPeriod, 300.0)}).empty());  // first frame again
}

TEST(SignalRangeRule, NeverReadsTheSenderField) {
    SignalRangeRule rule;
    Message a = engine(0, 100.0);
    Message b = engine(kPeriod, 200.0);
    a.sender = 1;
    b.sender = 200;
    const auto with_attacker = run(rule, {a, b});
    rule.reset();
    a.sender = b.sender = 0;
    const auto without = run(rule, {a, b});
    ASSERT_EQ(with_attacker.size(), without.size());
    EXPECT_EQ(to_json(with_attacker[0]), to_json(without[0]));
}

TEST(SignalRangeRule, CustomLimitsAreHonoured) {
    SignalRangeConfig cfg;
    cfg.max_speed_accel_kph_per_s = 10.0;
    SignalRangeRule rule(cfg);
    EXPECT_FALSE(run(rule, {engine(0, 100.0), engine(kPeriod, 100.2)}).empty());  // 20 km/h/s > 10
}
