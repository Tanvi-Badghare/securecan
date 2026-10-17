// Milestone A acceptance tests: the demo lap, driven through real ECUs and a
// real Bus on a manual clock, must be consistent, timestamped and reproducible.

#include <gtest/gtest.h>

#include <algorithm>
#include <cmath>
#include <vector>

#include <securecan/bus/SignalCodec.hpp>
#include <securecan/ecu/BrakeECU.hpp>
#include <securecan/ecu/EngineECU.hpp>
#include <securecan/sim/DemoScenario.hpp>

using namespace securecan;

namespace {

/// Runs the whole scenario deterministically and returns every frame.
std::vector<Message> run_lap(const StateSource& scenario) {
    TimestampUs now = 0;
    Bus bus([&now] { return now; });
    std::vector<Message> frames;
    bus.subscribe([&frames](const Message& m) { frames.push_back(m); });

    EngineECU engine(bus, scenario);
    BrakeECU brake(bus, scenario);

    const TimestampUs step = 10'000;
    const auto end = static_cast<TimestampUs>(scenario.duration_s() * 1e6);
    for (TimestampUs t = 0; t <= end; t += step) {
        now = t;
        engine.tick_once(t);
        brake.tick_once(t);
    }
    return frames;
}

}  // namespace

TEST(DemoScenario, HasTheExpectedShape) {
    const auto lap = make_demo_scenario();
    EXPECT_NEAR(lap->duration_s(), 14.0, 1e-9);

    const VehicleState straight = lap->at(3.0);
    EXPECT_EQ(straight.throttle_pct, 100.0);
    EXPECT_FALSE(straight.brake_on);
    EXPECT_GT(straight.speed_kph, 250.0);

    const VehicleState braking = lap->at(6.5);
    EXPECT_TRUE(braking.brake_on);
    EXPECT_EQ(braking.throttle_pct, 0.0);
    EXPECT_GT(braking.brake_pressure_bar, 100.0);

    const VehicleState corner = lap->at(9.0);
    EXPECT_GT(corner.steering_deg, 40.0);  // left-hand corner
    EXPECT_LT(corner.speed_kph, 100.0);

    const VehicleState exit = lap->at(13.5);
    EXPECT_EQ(exit.throttle_pct, 100.0);
    EXPECT_FALSE(exit.brake_on);
}

TEST(DemoScenario, ChannelsAgreeWithEachOther) {
    const auto lap = make_demo_scenario();

    // Exactly consistent at keyframes (rpm is computed from speed and gear).
    for (const double t : {0.0, 2.0, 4.0, 6.0, 9.0, 12.0, 14.0}) {
        const VehicleState s = lap->at(t);
        EXPECT_NEAR(s.rpm, s.speed_kph * demo_rpm_per_kph(s.gear), 1.0);
    }

    // Between keyframes, rpm stays within 35 % of speed x ratio. The slack
    // covers the 50 ms windows around each gear change; the future
    // speed/rpm/gear detection rule must tolerate the same.
    for (int i = 0; i <= 1400; ++i) {
        const VehicleState s = lap->at(i * 0.01);
        const double expected = s.speed_kph * demo_rpm_per_kph(s.gear);
        EXPECT_GT(s.rpm, 0.65 * expected);
        EXPECT_LT(s.rpm, 1.35 * expected);
    }
}

TEST(DemoScenario, ThrottleAndBrakeOverlapOnlyBriefly) {
    const auto lap = make_demo_scenario();
    int overlap_ms = 0;
    for (int i = 0; i <= 14000; ++i) {
        const VehicleState s = lap->at(i * 0.001);
        if (s.throttle_pct > 20.0 && s.brake_pressure_bar > 20.0) ++overlap_ms;
    }
    EXPECT_LT(overlap_ms, 50);  // a real driver may overlap briefly, never for long
}

TEST(DemoScenario, StaysInsideEveryCodecRange) {
    const auto lap = make_demo_scenario();
    for (int i = 0; i <= 1400; ++i) {
        const VehicleState s = lap->at(i * 0.01);
        EXPECT_GE(s.speed_kph, 0.0);
        EXPECT_LE(s.speed_kph, codec::kSpeedMax);
        EXPECT_LE(s.rpm, codec::kRpmMax);
        EXPECT_GE(s.throttle_pct, 0.0);
        EXPECT_LE(s.throttle_pct, 100.0);
        EXPECT_LE(s.brake_pressure_bar, codec::kPressureMax);
        EXPECT_LE(std::abs(s.steering_deg), codec::kSteeringMax);
        EXPECT_GE(s.gear, 0);
        EXPECT_LE(s.gear, 8);
    }
}

TEST(VehicleScenario, EveryFrameIsValidDecodableAndTimestamped) {
    const auto lap = make_demo_scenario();
    const auto frames = run_lap(*lap);

    ASSERT_EQ(frames.size(), 2u * 1401u);  // 14 s at 100 Hz, inclusive of t = 0, two ECUs
    for (const Message& m : frames) {
        EXPECT_TRUE(m.is_valid());
        const bool ok = decode_engine(m).has_value() || decode_brake(m).has_value();
        EXPECT_TRUE(ok);
    }
}

TEST(VehicleScenario, TimestampsAreMonotonicAndExactlyOnePeriodApart) {
    const auto lap = make_demo_scenario();
    const auto frames = run_lap(*lap);

    TimestampUs last_engine = 0;
    TimestampUs last_brake = 0;
    bool first_engine = true;
    bool first_brake = true;
    for (std::size_t i = 1; i < frames.size(); ++i) {
        EXPECT_GE(frames[i].timestamp_us, frames[i - 1].timestamp_us);
    }
    for (const Message& m : frames) {
        TimestampUs& last = (m.id == can_id::ENGINE_STATUS) ? last_engine : last_brake;
        bool& first = (m.id == can_id::ENGINE_STATUS) ? first_engine : first_brake;
        if (!first) EXPECT_EQ(m.timestamp_us - last, 10'000u);
        last = m.timestamp_us;
        first = false;
    }
}

TEST(VehicleScenario, SameInputGivesIdenticalFrames) {
    const auto lap = make_demo_scenario();
    const auto a = run_lap(*lap);
    const auto b = run_lap(*lap);
    ASSERT_EQ(a.size(), b.size());
    for (std::size_t i = 0; i < a.size(); ++i) {
        EXPECT_TRUE(a[i] == b[i]);
    }
}

TEST(VehicleScenario, EngineFramesMatchTheSourceWithinQuantisation) {
    const auto lap = make_demo_scenario();
    for (const Message& m : run_lap(*lap)) {
        const auto sig = decode_engine(m);
        if (!sig) continue;
        const VehicleState s = lap->at(static_cast<double>(m.timestamp_us) * 1e-6);
        EXPECT_NEAR(sig->speed_kph, s.speed_kph, 0.006);
        EXPECT_NEAR(sig->rpm, s.rpm, 0.51);
        EXPECT_NEAR(sig->throttle_pct, s.throttle_pct, 0.26);
        EXPECT_EQ(static_cast<int>(sig->gear), s.gear);
    }
}

TEST(VehicleScenario, BrakeAndEngineFramesTellTheSameStory) {
    // While heavy brake pressure is on the bus, the engine frames must show
    // the car slowing down and the throttle closed. This is the cross-signal
    // consistency the detector will later rely on.
    const auto lap = make_demo_scenario();
    const auto frames = run_lap(*lap);

    std::vector<double> speed(1401, 0.0);
    std::vector<double> throttle(1401, 0.0);
    std::vector<double> pressure(1401, 0.0);
    for (const Message& m : frames) {
        const auto idx = static_cast<std::size_t>(m.timestamp_us / 10'000);
        if (const auto e = decode_engine(m)) {
            speed[idx] = e->speed_kph;
            throttle[idx] = e->throttle_pct;
        } else if (const auto b = decode_brake(m)) {
            pressure[idx] = b->pressure_bar;
        }
    }

    int heavy_samples = 0;
    for (std::size_t i = 10; i < speed.size(); ++i) {
        if (pressure[i] > 100.0) {
            ++heavy_samples;
            EXPECT_LT(throttle[i], 1.0);
            EXPECT_LT(speed[i], speed[i - 10]);  // slower than 100 ms earlier
        }
    }
    EXPECT_GT(heavy_samples, 50);  // the braking zone really is in the data
}
