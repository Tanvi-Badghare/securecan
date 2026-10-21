#include <gtest/gtest.h>

#include <chrono>
#include <thread>
#include <vector>

#include <securecan/bus/SignalCodec.hpp>
#include <securecan/ecu/BrakeECU.hpp>
#include <securecan/ecu/EngineECU.hpp>
#include <securecan/ecu/SteeringECU.hpp>
#include <securecan/sim/StateSource.hpp>

using namespace securecan;
using namespace std::chrono_literals;

namespace {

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

VehicleState steering_state(double deg) {
    VehicleState s;
    s.steering_deg = deg;
    return s;
}

struct Rig {
    TimestampUs now = 0;
    Bus bus{[this] { return now; }};
    std::vector<Message> frames;
    Rig() {
        bus.subscribe([this](const Message& m) { frames.push_back(m); });
    }
};

}  // namespace

TEST(SteeringECU, PublishesEncodedAngleWithSenderAndBusTimestamp) {
    Rig rig;
    const FixedSource src(steering_state(-37.5));
    SteeringECU ecu(rig.bus, src);

    rig.now = 42'000;
    ecu.tick_once(rig.now);

    ASSERT_EQ(rig.frames.size(), 1u);
    const Message& m = rig.frames[0];
    EXPECT_EQ(m.id, can_id::STEERING_STATUS);
    EXPECT_EQ(m.dlc, 4u);
    EXPECT_EQ(m.sender, node::STEERING);
    EXPECT_EQ(m.timestamp_us, 42'000u);

    const auto sig = decode_steering(m);
    ASSERT_TRUE(sig.has_value());
    EXPECT_NEAR(sig->angle_deg, -37.5, 0.05);
}

TEST(SteeringECU, PositiveMeansLeftAndSignSurvivesTheWire) {
    Rig rig;
    const FixedSource left(steering_state(120.0));
    const FixedSource right(steering_state(-120.0));
    SteeringECU a(rig.bus, left);
    SteeringECU b(rig.bus, right);
    a.tick_once(0);
    b.tick_once(0);

    ASSERT_EQ(rig.frames.size(), 2u);
    EXPECT_GT(decode_steering(rig.frames[0])->angle_deg, 0.0);
    EXPECT_LT(decode_steering(rig.frames[1])->angle_deg, 0.0);
}

TEST(SteeringECU, ClampsToTheCodecRange) {
    Rig rig;
    const FixedSource hi(steering_state(400.0));
    const FixedSource lo(steering_state(-400.0));
    SteeringECU a(rig.bus, hi);
    SteeringECU b(rig.bus, lo);
    a.tick_once(0);
    b.tick_once(0);

    ASSERT_EQ(rig.frames.size(), 2u);
    EXPECT_EQ(decode_steering(rig.frames[0])->angle_deg, 270.0);
    EXPECT_EQ(decode_steering(rig.frames[1])->angle_deg, -270.0);
}

TEST(SteeringECU, LivenessCounterWrapsAt256) {
    Rig rig;
    const FixedSource src(steering_state(0.0));
    SteeringECU ecu(rig.bus, src);
    for (int i = 0; i < 260; ++i) ecu.tick_once(static_cast<TimestampUs>(i) * 10'000);

    ASSERT_EQ(rig.frames.size(), 260u);
    for (std::size_t i = 0; i < rig.frames.size(); ++i) {
        EXPECT_EQ(static_cast<std::size_t>(decode_steering(rig.frames[i])->counter), i % 256);
    }
}

TEST(SteeringECU, ExposesNameNodeAndDefaultPeriod) {
    Rig rig;
    const FixedSource src(steering_state(0.0));
    SteeringECU ecu(rig.bus, src);
    EXPECT_EQ(ecu.name(), "SteeringECU");
    EXPECT_EQ(ecu.node_id(), node::STEERING);
    EXPECT_EQ(ecu.period(), 10ms);
}

TEST(SteeringECU, ThreeEcusShareOneWorldStateAtOneTimestamp) {
    Rig rig;
    VehicleState s;
    s.speed_kph = 120.0;
    s.steering_deg = 45.0;
    s.brake_on = true;
    s.brake_pressure_bar = 30.0;
    const FixedSource src(s);
    EngineECU engine(rig.bus, src);
    BrakeECU brake(rig.bus, src);
    SteeringECU steering(rig.bus, src);

    rig.now = 7'000'000;
    engine.tick_once(rig.now);
    brake.tick_once(rig.now);
    steering.tick_once(rig.now);

    ASSERT_EQ(rig.frames.size(), 3u);
    for (const Message& m : rig.frames) EXPECT_EQ(m.timestamp_us, 7'000'000u);
    EXPECT_NEAR(decode_engine(rig.frames[0])->speed_kph, 120.0, 0.01);
    EXPECT_TRUE(decode_brake(rig.frames[1])->brake_on);
    EXPECT_NEAR(decode_steering(rig.frames[2])->angle_deg, 45.0, 0.05);
}

TEST(SteeringECU, StartStopPublishesAtRoughlyTheNominalRate) {
    Bus bus;
    const FixedSource src(steering_state(10.0));
    SteeringECU ecu(bus, src);
    ecu.start();
    std::this_thread::sleep_for(300ms);
    ecu.stop();
    EXPECT_GE(bus.published_count(), 8u);
    EXPECT_LE(bus.published_count(), 45u);
    EXPECT_FALSE(ecu.running());
}
