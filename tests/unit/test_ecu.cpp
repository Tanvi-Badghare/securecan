#include <gtest/gtest.h>

#include <chrono>
#include <stdexcept>
#include <thread>
#include <vector>

#include <securecan/bus/SignalCodec.hpp>
#include <securecan/ecu/BrakeECU.hpp>
#include <securecan/ecu/EngineECU.hpp>
#include <securecan/sim/StateSource.hpp>

using namespace securecan;
using namespace std::chrono_literals;

namespace {

/// Returns the same state at every time.
class FixedSource final : public StateSource {
public:
    explicit FixedSource(VehicleState s) : s_(s) {}
    VehicleState at(double t) const override {
        VehicleState out = s_;
        out.t_s = t;
        return out;
    }
    double duration_s() const override { return 100.0; }

private:
    VehicleState s_;
};

/// speed_kph = 10 * t, so a frame's content reveals which time was queried.
class RampSource final : public StateSource {
public:
    VehicleState at(double t) const override {
        VehicleState s;
        s.t_s = t;
        s.speed_kph = 10.0 * t;
        return s;
    }
    double duration_s() const override { return 100.0; }
};

class ThrowingSource final : public StateSource {
public:
    VehicleState at(double) const override { throw std::runtime_error("sensor failure"); }
    double duration_s() const override { return 1.0; }
};

VehicleState braking_state() {
    VehicleState s;
    s.speed_kph = 312.45;
    s.rpm = 12000.0;
    s.throttle_pct = 87.5;
    s.gear = 7;
    s.brake_pressure_bar = 87.3;
    s.brake_on = true;
    return s;
}

/// Bus with a hand-driven clock that records every frame.
struct Rig {
    TimestampUs now = 0;
    Bus bus{[this] { return now; }};
    std::vector<Message> frames;
    Rig() {
        bus.subscribe([this](const Message& m) { frames.push_back(m); });
    }
};

}  // namespace

// ------------------------------------------------------------ frame content

TEST(EngineECU, PublishesEncodedStateWithSenderAndBusTimestamp) {
    Rig rig;
    const FixedSource src(braking_state());
    EngineECU ecu(rig.bus, src);

    rig.now = 5'000'000;
    ecu.tick_once(rig.now);

    ASSERT_EQ(rig.frames.size(), 1u);
    const Message& m = rig.frames[0];
    EXPECT_EQ(m.id, can_id::ENGINE_STATUS);
    EXPECT_EQ(m.sender, node::ENGINE);
    EXPECT_EQ(m.timestamp_us, 5'000'000u);

    const auto sig = decode_engine(m);
    ASSERT_TRUE(sig.has_value());
    EXPECT_NEAR(sig->rpm, 12000.0, 0.5);
    EXPECT_NEAR(sig->throttle_pct, 87.5, 0.25);
    EXPECT_NEAR(sig->speed_kph, 312.45, 0.005);
    EXPECT_EQ(sig->gear, 7u);
}

TEST(BrakeECU, PublishesPressureAndFlag) {
    Rig rig;
    const FixedSource src(braking_state());
    BrakeECU ecu(rig.bus, src);

    rig.now = 1234;
    ecu.tick_once(rig.now);

    ASSERT_EQ(rig.frames.size(), 1u);
    const Message& m = rig.frames[0];
    EXPECT_EQ(m.id, can_id::BRAKE_STATUS);
    EXPECT_EQ(m.sender, node::BRAKE);
    EXPECT_EQ(m.timestamp_us, 1234u);

    const auto sig = decode_brake(m);
    ASSERT_TRUE(sig.has_value());
    EXPECT_NEAR(sig->pressure_bar, 87.3, 0.05);
    EXPECT_TRUE(sig->brake_on);
}

TEST(ECU, ReadsStateAtBusTimeConvertedToSeconds) {
    Rig rig;
    const RampSource src;
    EngineECU ecu(rig.bus, src);

    rig.now = 2'500'000;  // 2.5 s
    ecu.tick_once(rig.now);

    ASSERT_EQ(rig.frames.size(), 1u);
    const auto sig = decode_engine(rig.frames[0]);
    ASSERT_TRUE(sig.has_value());
    EXPECT_NEAR(sig->speed_kph, 25.0, 0.01);
}

TEST(ECU, EnginesAndBrakesShareOneWorldState) {
    Rig rig;
    const RampSource src;
    EngineECU engine(rig.bus, src);
    BrakeECU brake(rig.bus, src);

    rig.now = 1'000'000;
    engine.tick_once(rig.now);
    brake.tick_once(rig.now);

    ASSERT_EQ(rig.frames.size(), 2u);
    EXPECT_EQ(rig.frames[0].timestamp_us, rig.frames[1].timestamp_us);
    EXPECT_NE(rig.frames[0].id, rig.frames[1].id);
}

TEST(ECU, LivenessCounterIncrementsAndWrapsAt256) {
    Rig rig;
    const FixedSource src(braking_state());
    EngineECU ecu(rig.bus, src);

    for (int i = 0; i < 258; ++i) {
        rig.now = static_cast<TimestampUs>(i) * 10'000;
        ecu.tick_once(rig.now);
    }

    ASSERT_EQ(rig.frames.size(), 258u);
    for (std::size_t i = 0; i < rig.frames.size(); ++i) {
        const auto sig = decode_engine(rig.frames[i]);
        ASSERT_TRUE(sig.has_value());
        EXPECT_EQ(static_cast<std::size_t>(sig->counter), i % 256);
    }
}

TEST(ECU, TickOnceCountsTicks) {
    Rig rig;
    const FixedSource src(braking_state());
    EngineECU ecu(rig.bus, src);
    EXPECT_EQ(ecu.ticks(), 0u);
    ecu.tick_once(0);
    ecu.tick_once(10'000);
    EXPECT_EQ(ecu.ticks(), 2u);
}

TEST(ECU, ExposesNameNodeAndPeriod) {
    Rig rig;
    const FixedSource src(braking_state());
    EngineECU engine(rig.bus, src);
    BrakeECU brake(rig.bus, src, 20ms);
    EXPECT_EQ(engine.name(), "EngineECU");
    EXPECT_EQ(engine.node_id(), node::ENGINE);
    EXPECT_EQ(engine.period(), 10ms);
    EXPECT_EQ(brake.name(), "BrakeECU");
    EXPECT_EQ(brake.period(), 20ms);
}

TEST(ECU, ThrowingSourceIsCountedAndDoesNotEscape) {
    Rig rig;
    const ThrowingSource src;
    EngineECU ecu(rig.bus, src);

    EXPECT_NO_THROW(ecu.tick_once(0));
    EXPECT_EQ(ecu.tick_errors(), 1u);
    EXPECT_EQ(rig.frames.size(), 0u);
}

TEST(ECU, RejectsNonPositivePeriod) {
    Rig rig;
    const FixedSource src(braking_state());
    EXPECT_THROW(EngineECU(rig.bus, src, 0us), std::invalid_argument);
    EXPECT_THROW(BrakeECU(rig.bus, src, -5ms), std::invalid_argument);
}

// ----------------------------------------------------------------- lifecycle

TEST(ECULifecycle, StartAndStopAreIdempotent) {
    Bus bus;
    const FixedSource src(braking_state());
    EngineECU ecu(bus, src);

    EXPECT_FALSE(ecu.running());
    ecu.stop();  // stopping a never-started ECU is harmless
    ecu.start();
    ecu.start();  // second start must not create a second thread
    EXPECT_TRUE(ecu.running());
    std::this_thread::sleep_for(100ms);
    ecu.stop();
    ecu.stop();
    EXPECT_FALSE(ecu.running());
    EXPECT_GT(bus.published_count(), 3u);
}

TEST(ECULifecycle, StopsPublishingAfterStop) {
    Bus bus;
    const FixedSource src(braking_state());
    EngineECU ecu(bus, src);
    ecu.start();
    std::this_thread::sleep_for(60ms);
    ecu.stop();

    const auto after_stop = bus.published_count();
    std::this_thread::sleep_for(60ms);
    EXPECT_EQ(bus.published_count(), after_stop);
}

TEST(ECULifecycle, CanBeRestartedAfterStop) {
    Bus bus;
    const FixedSource src(braking_state());
    EngineECU ecu(bus, src);

    ecu.start();
    std::this_thread::sleep_for(60ms);
    ecu.stop();
    const auto first = bus.published_count();
    EXPECT_GT(first, 0u);

    ecu.start();
    std::this_thread::sleep_for(60ms);
    ecu.stop();
    EXPECT_GT(bus.published_count(), first);
}

TEST(ECULifecycle, DestructorStopsARunningThread) {
    Bus bus;
    const FixedSource src(braking_state());
    {
        EngineECU ecu(bus, src);
        ecu.start();
        std::this_thread::sleep_for(50ms);
    }  // must join here; a leak or crash would fail the test run
    const auto after = bus.published_count();
    std::this_thread::sleep_for(50ms);
    EXPECT_EQ(bus.published_count(), after);
}

TEST(ECULifecycle, LiveRateRoughlyMatchesPeriod) {
    // Deliberately loose bounds: CI machines are noisy. This catches a
    // sleep_for/sleep_until mistake (rate far too low) or a busy loop (far too high).
    Bus bus;
    const FixedSource src(braking_state());
    EngineECU ecu(bus, src, 10ms);
    ecu.start();
    std::this_thread::sleep_for(300ms);
    ecu.stop();

    EXPECT_GE(bus.published_count(), 8u);   // ideal is ~30
    EXPECT_LE(bus.published_count(), 45u);
}
