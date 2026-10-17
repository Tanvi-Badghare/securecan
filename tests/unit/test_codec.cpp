#include <gtest/gtest.h>

#include <cmath>
#include <limits>

#include <securecan/bus/SignalCodec.hpp>

using namespace securecan;

// ------------------------------------------------------------------ engine

TEST(CodecEngine, RoundTripWithinQuantisation) {
    const auto out = decode_engine(encode(EngineSignals{12000.0, 87.5, 312.45, 7, 9}));
    ASSERT_TRUE(out.has_value());
    EXPECT_NEAR(out->rpm, 12000.0, 0.5);
    EXPECT_NEAR(out->throttle_pct, 87.5, 0.25);
    EXPECT_NEAR(out->speed_kph, 312.45, 0.005);
    EXPECT_EQ(out->gear, 7u);
    EXPECT_EQ(out->counter, 9u);
}

TEST(CodecEngine, ByteLayoutMatchesSignalSpec) {
    // This test pins docs/signals.md. If it fails, the wire format changed.
    const Message m = encode(EngineSignals{12000.0, 87.5, 312.45, 7, 9});
    EXPECT_EQ(m.id, 0x110u);
    EXPECT_EQ(m.dlc, 8u);
    EXPECT_EQ(m.data[0], 0xE0u);  // rpm 12000 = 0x2EE0, little-endian
    EXPECT_EQ(m.data[1], 0x2Eu);
    EXPECT_EQ(m.data[2], 175u);   // 87.5 % / 0.5
    EXPECT_EQ(m.data[3], 7u);     // gear
    EXPECT_EQ(m.data[4], 0x0Du);  // speed 31245 = 0x7A0D
    EXPECT_EQ(m.data[5], 0x7Au);
    EXPECT_EQ(m.data[6], 0u);     // reserved
    EXPECT_EQ(m.data[7], 9u);     // counter
}

TEST(CodecEngine, ClampsOutOfRangeInputs) {
    const auto hi = decode_engine(encode(EngineSignals{99999.0, 150.0, 999.0, 200, 0}));
    ASSERT_TRUE(hi.has_value());
    EXPECT_EQ(hi->rpm, 15000.0);
    EXPECT_EQ(hi->throttle_pct, 100.0);
    EXPECT_EQ(hi->speed_kph, 400.0);
    EXPECT_EQ(hi->gear, 8u);

    const auto lo = decode_engine(encode(EngineSignals{-5.0, -1.0, -20.0, 0, 0}));
    ASSERT_TRUE(lo.has_value());
    EXPECT_EQ(lo->rpm, 0.0);
    EXPECT_EQ(lo->throttle_pct, 0.0);
    EXPECT_EQ(lo->speed_kph, 0.0);
}

TEST(CodecEngine, NonFiniteInputsEncodeAsZero) {
    const double nan = std::numeric_limits<double>::quiet_NaN();
    const double inf = std::numeric_limits<double>::infinity();
    const auto out = decode_engine(encode(EngineSignals{nan, inf, -inf, 1, 0}));
    ASSERT_TRUE(out.has_value());
    EXPECT_EQ(out->rpm, 0.0);
    EXPECT_EQ(out->throttle_pct, 0.0);
    EXPECT_EQ(out->speed_kph, 0.0);
}

TEST(CodecEngine, EverySpeedStepRoundTrips) {
    for (int raw = 0; raw <= 40000; raw += 7) {
        const double kph = raw * 0.01;
        const auto out = decode_engine(encode(EngineSignals{0.0, 0.0, kph, 0, 0}));
        ASSERT_TRUE(out.has_value());
        EXPECT_NEAR(out->speed_kph, kph, 0.0051);
    }
}

TEST(CodecEngine, CounterPassesThroughAllValues) {
    for (int c = 0; c < 256; ++c) {
        const auto out = decode_engine(
            encode(EngineSignals{0.0, 0.0, 0.0, 0, static_cast<std::uint8_t>(c)}));
        ASSERT_TRUE(out.has_value());
        EXPECT_EQ(static_cast<int>(out->counter), c);
    }
}

TEST(CodecEngine, RejectsWrongIdAndDlc) {
    Message m = encode(EngineSignals{1000.0, 10.0, 50.0, 1, 0});
    m.dlc = 4;
    EXPECT_FALSE(decode_engine(m).has_value());
    m.dlc = 8;
    m.id = can_id::BRAKE_STATUS;
    EXPECT_FALSE(decode_engine(m).has_value());
}

TEST(CodecEngine, RejectsIllegalRawValues) {
    const Message good = encode(EngineSignals{1000.0, 10.0, 50.0, 1, 0});

    Message bad_gear = good;
    bad_gear.data[3] = 9;
    EXPECT_FALSE(decode_engine(bad_gear).has_value());

    Message bad_rpm = good;  // 15001 = 0x3A99
    bad_rpm.data[0] = 0x99;
    bad_rpm.data[1] = 0x3A;
    EXPECT_FALSE(decode_engine(bad_rpm).has_value());

    Message bad_throttle = good;
    bad_throttle.data[2] = 201;
    EXPECT_FALSE(decode_engine(bad_throttle).has_value());

    Message bad_speed = good;  // 40001 = 0x9C41
    bad_speed.data[4] = 0x41;
    bad_speed.data[5] = 0x9C;
    EXPECT_FALSE(decode_engine(bad_speed).has_value());
}

// ------------------------------------------------------------------- brake

TEST(CodecBrake, RoundTripAndLayout) {
    const Message m = encode(BrakeSignals{87.3, true, 42});
    EXPECT_EQ(m.id, 0x100u);
    EXPECT_EQ(m.dlc, 4u);
    EXPECT_EQ(m.data[0], 0x69u);  // 873 = 0x0369, little-endian: 0x69 0x03
    EXPECT_EQ(m.data[1], 0x03u);
    EXPECT_EQ(m.data[2], 1u);
    EXPECT_EQ(m.data[3], 42u);

    const auto out = decode_brake(m);
    ASSERT_TRUE(out.has_value());
    EXPECT_NEAR(out->pressure_bar, 87.3, 0.05);
    EXPECT_TRUE(out->brake_on);
    EXPECT_EQ(out->counter, 42u);
}

TEST(CodecBrake, ClampsAndRejects) {
    const auto hi = decode_brake(encode(BrakeSignals{500.0, false, 0}));
    ASSERT_TRUE(hi.has_value());
    EXPECT_EQ(hi->pressure_bar, 200.0);
    EXPECT_FALSE(hi->brake_on);

    Message m = encode(BrakeSignals{10.0, true, 0});
    m.data[2] = 2;  // flag must be 0 or 1
    EXPECT_FALSE(decode_brake(m).has_value());

    m = encode(BrakeSignals{10.0, true, 0});
    m.data[0] = 0xD1;  // 2001 = 0x07D1 > 2000
    m.data[1] = 0x07;
    EXPECT_FALSE(decode_brake(m).has_value());

    m = encode(BrakeSignals{10.0, true, 0});
    m.dlc = 8;
    EXPECT_FALSE(decode_brake(m).has_value());
}

// ---------------------------------------------------------------- steering

TEST(CodecSteering, NegativeAnglesUseTwosComplement) {
    const Message m = encode(SteeringSignals{-12.3, 5});
    EXPECT_EQ(m.id, 0x120u);
    EXPECT_EQ(m.dlc, 4u);
    EXPECT_EQ(m.data[0], 0x85u);  // -123 = 0xFF85
    EXPECT_EQ(m.data[1], 0xFFu);

    const auto out = decode_steering(m);
    ASSERT_TRUE(out.has_value());
    EXPECT_NEAR(out->angle_deg, -12.3, 0.05);
    EXPECT_EQ(out->counter, 5u);
}

TEST(CodecSteering, ClampsToPlusMinus270AndRejectsBeyond) {
    const auto left = decode_steering(encode(SteeringSignals{1000.0, 0}));
    const auto right = decode_steering(encode(SteeringSignals{-1000.0, 0}));
    ASSERT_TRUE(left.has_value());
    ASSERT_TRUE(right.has_value());
    EXPECT_EQ(left->angle_deg, 270.0);
    EXPECT_EQ(right->angle_deg, -270.0);

    Message m = encode(SteeringSignals{0.0, 0});
    m.data[0] = 0x8D;  // 2701 = 0x0A8D
    m.data[1] = 0x0A;
    EXPECT_FALSE(decode_steering(m).has_value());

    m.data[0] = 0x73;  // -2701 = 0xF573
    m.data[1] = 0xF5;
    EXPECT_FALSE(decode_steering(m).has_value());
}

TEST(Codec, DecodersIgnoreFramesOfOtherIds) {
    const Message engine = encode(EngineSignals{});
    const Message brake = encode(BrakeSignals{});
    const Message steering = encode(SteeringSignals{});
    EXPECT_FALSE(decode_brake(engine).has_value());
    EXPECT_FALSE(decode_steering(engine).has_value());
    EXPECT_FALSE(decode_engine(brake).has_value());
    EXPECT_FALSE(decode_engine(steering).has_value());
}
