#include <gtest/gtest.h>

#include <string>
#include <vector>

#include <securecan/bus/SignalCodec.hpp>
#include <securecan/detection/rules/CrossSignalRule.hpp>

using namespace securecan;

namespace {

constexpr TimestampUs kMs = 1'000;
constexpr TimestampUs kPeriod = 10 * kMs;

/// What the car is doing for a stretch of time.
struct Phase {
    double speed0 = 200.0;
    double speed_slope_kph_per_s = 0.0;
    double rpm = 9200.0;
    double throttle = 50.0;
    int gear = 5;
    double bar = 0.0;
    bool brake_on = false;
    bool send_engine = true;
    bool send_brake = true;
};

/// Sends engine and brake frames every 10 ms for [from_us, to_us).
void feed(CrossSignalRule& rule, std::vector<Alert>& out, TimestampUs from_us, TimestampUs to_us,
          const Phase& p) {
    for (TimestampUs t = from_us; t < to_us; t += kPeriod) {
        const double seconds = static_cast<double>(t - from_us) * 1e-6;
        const double speed = p.speed0 + p.speed_slope_kph_per_s * seconds;
        if (p.send_engine) {
            Message e = encode(EngineSignals{p.rpm, p.throttle, speed,
                                             static_cast<std::uint8_t>(p.gear), 0});
            e.timestamp_us = t;
            rule.on_message(e, out);
        }
        if (p.send_brake) {
            Message b = encode(BrakeSignals{p.bar, p.brake_on, 0});
            b.timestamp_us = t;
            rule.on_message(b, out);
        }
    }
}

std::size_t count(const std::vector<Alert>& alerts, const std::string& rule) {
    std::size_t n = 0;
    for (const auto& a : alerts) {
        if (a.rule == rule) ++n;
    }
    return n;
}

CrossSignalConfig with_gear5_ratio() {
    CrossSignalConfig cfg;
    cfg.rpm_per_kph[5] = 46.0;  // 200 km/h -> 9200 rpm
    return cfg;
}

}  // namespace

// ------------------------------------------------------ throttle + brake

TEST(CrossSignalOverlap, SustainedOverlapAlertsOnceAfterTheThreshold) {
    CrossSignalRule rule;
    std::vector<Alert> out;
    Phase p;
    p.throttle = 100.0;
    p.bar = 80.0;
    p.brake_on = true;
    feed(rule, out, 1'000'000, 1'400'000, p);  // 400 ms

    ASSERT_EQ(out.size(), 1u);
    EXPECT_EQ(out[0].rule, "throttle_brake_overlap");
    EXPECT_EQ(out[0].severity, Severity::Warning);
    EXPECT_GE(out[0].t_us, 1'000'000u + 300 * kMs);
    EXPECT_LT(out[0].t_us, 1'000'000u + 320 * kMs);
    EXPECT_NE(out[0].detail.find("100.0 %"), std::string::npos);
}

TEST(CrossSignalOverlap, BriefOverlapIsNormalDrivingAndTolerated) {
    CrossSignalRule rule;
    std::vector<Alert> out;
    Phase on;
    on.throttle = 100.0;
    on.bar = 80.0;
    on.brake_on = true;
    feed(rule, out, 0, 250 * kMs, on);  // 250 ms < 300 ms
    feed(rule, out, 250 * kMs, 600 * kMs, Phase{});
    EXPECT_TRUE(out.empty());
}

TEST(CrossSignalOverlap, ReArmsForASecondEpisode) {
    CrossSignalRule rule;
    std::vector<Alert> out;
    Phase on;
    on.throttle = 100.0;
    on.bar = 80.0;
    on.brake_on = true;
    feed(rule, out, 0, 400 * kMs, on);
    feed(rule, out, 400 * kMs, 500 * kMs, Phase{});
    feed(rule, out, 500 * kMs, 900 * kMs, on);
    EXPECT_EQ(count(out, "throttle_brake_overlap"), 2u);
}

TEST(CrossSignalOverlap, NeedsBothThresholdsExceeded) {
    CrossSignalRule rule;
    std::vector<Alert> out;
    Phase p;
    p.throttle = 15.0;   // below 20 %
    p.bar = 80.0;
    p.brake_on = true;
    feed(rule, out, 0, 600 * kMs, p);
    p.throttle = 100.0;
    p.bar = 10.0;        // below 20 bar
    feed(rule, out, 600 * kMs, 1200 * kMs, p);
    EXPECT_EQ(count(out, "throttle_brake_overlap"), 0u);
}

TEST(CrossSignalOverlap, StaleBrakeValueTakesNoPart) {
    CrossSignalRule rule;
    std::vector<Alert> out;
    Phase both;
    both.throttle = 100.0;
    both.bar = 80.0;
    both.brake_on = true;
    feed(rule, out, 0, 2 * kPeriod, both);   // brake says 80 bar once...
    Phase engine_only = both;
    engine_only.send_brake = false;          // ...then the brake ECU goes silent
    feed(rule, out, 2 * kPeriod, 1'000 * kMs, engine_only);
    EXPECT_EQ(count(out, "throttle_brake_overlap"), 0u);
}

TEST(CrossSignalOverlap, ADataGapRestartsTheClock) {
    CrossSignalRule rule;
    std::vector<Alert> out;
    Phase on;
    on.throttle = 100.0;
    on.bar = 80.0;
    on.brake_on = true;
    feed(rule, out, 0, 200 * kMs, on);              // 200 ms of overlap
    feed(rule, out, 300 * kMs, 500 * kMs, on);      // 100 ms of silence, then 200 ms more
    EXPECT_EQ(count(out, "throttle_brake_overlap"), 0u);  // never 300 ms continuous
}

// ------------------------------------------------------- flag vs pressure

TEST(CrossSignalFlag, FlagOnWithNoPressureAlerts) {
    CrossSignalRule rule;
    std::vector<Alert> out;
    Phase p;
    p.throttle = 0.0;
    p.brake_on = true;
    p.bar = 0.0;
    feed(rule, out, 0, 400 * kMs, p);
    ASSERT_EQ(out.size(), 1u);
    EXPECT_EQ(out[0].rule, "brake_flag_pressure_mismatch");
    EXPECT_NE(out[0].detail.find("ON"), std::string::npos);
}

TEST(CrossSignalFlag, FlagOffWithHighPressureAlerts) {
    CrossSignalRule rule;
    std::vector<Alert> out;
    Phase p;
    p.throttle = 0.0;  // isolate this check from the overlap check
    p.brake_on = false;
    p.bar = 50.0;
    feed(rule, out, 0, 400 * kMs, p);
    ASSERT_EQ(out.size(), 1u);
    EXPECT_EQ(out[0].rule, "brake_flag_pressure_mismatch");
    EXPECT_NE(out[0].detail.find("OFF"), std::string::npos);
}

TEST(CrossSignalFlag, BriefMismatchAtTheEdgesOfAStopIsTolerated) {
    CrossSignalRule rule;
    std::vector<Alert> out;
    Phase p;
    p.throttle = 0.0;  // isolate this check from the overlap check
    p.brake_on = true;
    p.bar = 0.0;
    feed(rule, out, 0, 100 * kMs, p);   // flag leads the pressure ramp by 100 ms
    p.bar = 90.0;
    feed(rule, out, 100 * kMs, 600 * kMs, p);
    EXPECT_TRUE(out.empty());
}

TEST(CrossSignalFlag, ConsistentBrakeStatesAreQuiet) {
    CrossSignalRule rule;
    std::vector<Alert> out;
    Phase p;
    p.brake_on = true;
    p.bar = 80.0;
    p.throttle = 0.0;
    feed(rule, out, 0, 500 * kMs, p);
    p.brake_on = false;
    p.bar = 0.0;
    feed(rule, out, 500 * kMs, 1000 * kMs, p);
    EXPECT_TRUE(out.empty());
}

// ------------------------------------------------------- speed/rpm/gear

TEST(CrossSignalGear, MatchingRpmIsQuiet) {
    CrossSignalRule rule(with_gear5_ratio());
    std::vector<Alert> out;
    feed(rule, out, 0, 1000 * kMs, Phase{});  // 200 km/h, gear 5, 9200 rpm
    EXPECT_TRUE(out.empty());
}

TEST(CrossSignalGear, SustainedMismatchAlertsAndStatesTheExpectation) {
    CrossSignalRule rule(with_gear5_ratio());
    std::vector<Alert> out;
    Phase p;
    p.rpm = 5000.0;  // should be ~9200
    feed(rule, out, 0, 400 * kMs, p);
    ASSERT_EQ(out.size(), 1u);
    EXPECT_EQ(out[0].rule, "speed_rpm_gear_mismatch");
    EXPECT_NE(out[0].detail.find("9200"), std::string::npos);
    EXPECT_NE(out[0].detail.find("5000"), std::string::npos);
}

TEST(CrossSignalGear, BriefMismatchDuringAGearChangeIsTolerated) {
    CrossSignalRule rule(with_gear5_ratio());
    std::vector<Alert> out;
    Phase wrong;
    wrong.rpm = 5000.0;
    feed(rule, out, 0, 100 * kMs, wrong);
    feed(rule, out, 100 * kMs, 600 * kMs, Phase{});
    EXPECT_TRUE(out.empty());
}

TEST(CrossSignalGear, ToleranceBoundary) {
    CrossSignalRule inside(with_gear5_ratio());
    CrossSignalRule outside(with_gear5_ratio());
    std::vector<Alert> a, b;
    Phase p;
    p.rpm = 9200.0 * 1.15;  // 15 % off: within the 20 % tolerance
    feed(inside, a, 0, 600 * kMs, p);
    p.rpm = 9200.0 * 1.30;  // 30 % off
    feed(outside, b, 0, 600 * kMs, p);
    EXPECT_TRUE(a.empty());
    EXPECT_EQ(b.size(), 1u);
}

TEST(CrossSignalGear, SkippedWhenNeutralSlowOrNoRatioKnown) {
    std::vector<Alert> out;
    Phase wrong;
    wrong.rpm = 3000.0;

    CrossSignalRule neutral(with_gear5_ratio());
    Phase n = wrong;
    n.gear = 0;
    feed(neutral, out, 0, 600 * kMs, n);

    CrossSignalRule slow(with_gear5_ratio());
    Phase s = wrong;
    s.speed0 = 20.0;  // below 30 km/h
    feed(slow, out, 0, 600 * kMs, s);

    CrossSignalRule unknown_gear(with_gear5_ratio());
    Phase g = wrong;
    g.gear = 3;  // no ratio configured for gear 3
    feed(unknown_gear, out, 0, 600 * kMs, g);

    CrossSignalRule no_table;  // default config: all ratios zero -> check inactive
    feed(no_table, out, 0, 600 * kMs, wrong);

    EXPECT_TRUE(out.empty());
}

// ------------------------------------------------- unexplained deceleration

TEST(CrossSignalDecel, HardSlowingWithNoBrakeAndNoThrottleAlerts) {
    CrossSignalRule rule;
    std::vector<Alert> out;
    Phase p;
    p.speed0 = 300.0;
    p.speed_slope_kph_per_s = -108.0;  // 30 m/s^2, about 3 g
    p.throttle = 0.0;
    p.brake_on = false;
    p.bar = 0.0;
    feed(rule, out, 0, 600 * kMs, p);

    ASSERT_EQ(out.size(), 1u);
    EXPECT_EQ(out[0].rule, "unexplained_deceleration");
    // Needs a full 100 ms window first, then 200 ms sustained.
    EXPECT_GE(out[0].t_us, 300 * kMs);
    EXPECT_LT(out[0].t_us, 330 * kMs);
    EXPECT_NE(out[0].detail.find("30.0 m/s^2"), std::string::npos);
}

TEST(CrossSignalDecel, ExplainedByBrakeOrThrottleOrGentleSlowingIsQuiet) {
    std::vector<Alert> out;
    Phase p;
    p.speed0 = 300.0;
    p.speed_slope_kph_per_s = -108.0;
    p.throttle = 0.0;

    CrossSignalRule braking;
    Phase b = p;
    b.brake_on = true;
    b.bar = 120.0;
    feed(braking, out, 0, 600 * kMs, b);

    CrossSignalRule throttle_on;  // slowing with throttle open is wheelspin/drag, not this check
    Phase t = p;
    t.throttle = 60.0;
    feed(throttle_on, out, 0, 600 * kMs, t);

    CrossSignalRule gentle;
    Phase g = p;
    g.speed_slope_kph_per_s = -36.0;  // 10 m/s^2, about 1 g: ordinary lift-and-coast
    feed(gentle, out, 0, 600 * kMs, g);

    EXPECT_TRUE(out.empty());
}

TEST(CrossSignalDecel, AcceleratingNeverTriggers) {
    CrossSignalRule rule;
    std::vector<Alert> out;
    Phase p;
    p.speed_slope_kph_per_s = 100.0;
    p.throttle = 0.0;
    feed(rule, out, 0, 600 * kMs, p);
    EXPECT_TRUE(out.empty());
}

// ------------------------------------------------------- config and misc

TEST(CrossSignalConfigTest, EachCheckCanBeSwitchedOff) {
    CrossSignalConfig cfg = with_gear5_ratio();
    cfg.check_throttle_brake_overlap = false;
    cfg.check_brake_flag_consistency = false;
    cfg.check_speed_rpm_gear = false;
    cfg.check_unexplained_decel = false;
    CrossSignalRule rule(cfg);
    std::vector<Alert> out;

    Phase overlap;
    overlap.throttle = 100.0;
    overlap.bar = 80.0;
    overlap.brake_on = true;
    overlap.rpm = 2000.0;                       // also a gear mismatch
    feed(rule, out, 0, 600 * kMs, overlap);

    Phase flag;
    flag.brake_on = true;
    feed(rule, out, 600 * kMs, 1200 * kMs, flag);

    Phase decel;
    decel.speed0 = 300.0;
    decel.speed_slope_kph_per_s = -108.0;
    decel.throttle = 0.0;
    feed(rule, out, 1200 * kMs, 1800 * kMs, decel);
    EXPECT_TRUE(out.empty());
}

TEST(CrossSignalConfigTest, CustomDurationsAreHonoured) {
    CrossSignalConfig cfg;
    cfg.overlap_min_duration_us = 50 * kMs;
    CrossSignalRule rule(cfg);
    std::vector<Alert> out;
    Phase p;
    p.throttle = 100.0;
    p.bar = 80.0;
    p.brake_on = true;
    feed(rule, out, 0, 100 * kMs, p);
    EXPECT_EQ(count(out, "throttle_brake_overlap"), 1u);
}

TEST(CrossSignalRuleTest, IgnoresFramesItDoesNotUnderstand) {
    CrossSignalRule rule;
    std::vector<Alert> out;
    Message steer = encode(SteeringSignals{30.0, 0});
    steer.timestamp_us = 1000;
    Message unknown;
    unknown.id = 0x7AB;
    unknown.dlc = 8;
    rule.on_message(steer, out);
    rule.on_message(unknown, out);
    EXPECT_TRUE(out.empty());
}

TEST(CrossSignalRuleTest, LateFramesAreIgnored) {
    CrossSignalRule rule;
    std::vector<Alert> out;
    Phase p;
    p.throttle = 100.0;
    p.bar = 80.0;
    p.brake_on = true;
    feed(rule, out, 1'000'000, 1'200'000, p);   // 200 ms: no alert yet

    Message late = encode(BrakeSignals{0.0, false, 0});
    late.timestamp_us = 500'000;                // from long ago, delivered now
    rule.on_message(late, out);
    feed(rule, out, 1'200'000, 1'400'000, p);   // overlap continues
    EXPECT_EQ(count(out, "throttle_brake_overlap"), 1u);  // the late frame did not reset it
}

TEST(CrossSignalRuleTest, ResetForgetsEverything) {
    CrossSignalRule rule;
    std::vector<Alert> out;
    Phase p;
    p.throttle = 100.0;
    p.bar = 80.0;
    p.brake_on = true;
    feed(rule, out, 0, 250 * kMs, p);
    rule.reset();
    feed(rule, out, 250 * kMs, 500 * kMs, p);   // only 250 ms since the reset
    EXPECT_TRUE(out.empty());
}

TEST(CrossSignalRuleTest, NeverReadsTheSenderField) {
    Phase p;
    p.throttle = 100.0;
    p.bar = 80.0;
    p.brake_on = true;

    CrossSignalRule a;
    CrossSignalRule b;
    std::vector<Alert> out_a, out_b;
    // Same traffic, but every frame claims a different origin.
    for (TimestampUs t = 0; t < 400 * kMs; t += kPeriod) {
        Message e = encode(EngineSignals{9200.0, 100.0, 200.0, 5, 0});
        Message br = encode(BrakeSignals{80.0, true, 0});
        e.timestamp_us = br.timestamp_us = t;
        e.sender = 1;
        br.sender = 2;
        a.on_message(e, out_a);
        a.on_message(br, out_a);
        e.sender = 200;
        br.sender = 200;
        b.on_message(e, out_b);
        b.on_message(br, out_b);
    }
    ASSERT_EQ(out_a.size(), out_b.size());
    ASSERT_EQ(out_a.size(), 1u);
    EXPECT_EQ(to_json(out_a[0]), to_json(out_b[0]));
}
