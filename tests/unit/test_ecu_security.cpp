#include <gtest/gtest.h>

#include <memory>
#include <vector>

#include <securecan/bus/SignalCodec.hpp>
#include <securecan/ecu/BrakeECU.hpp>
#include <securecan/ecu/EngineECU.hpp>
#include <securecan/security/Authenticator.hpp>

using namespace securecan;

namespace {

class FixedSource final : public StateSource {
public:
    VehicleState at(double t) const override {
        VehicleState s;
        s.t_s = t;
        s.speed_kph = 120.0;
        s.brake_pressure_bar = 40.0;
        s.brake_on = true;
        return s;
    }
    double duration_s() const override { return 100.0; }
};

const std::vector<std::uint32_t> kIds = {can_id::BRAKE_STATUS, can_id::ENGINE_STATUS,
                                         can_id::STEERING_STATUS};

struct Rig {
    TimestampUs now = 0;
    Bus bus{[this] { return now; }};
    std::vector<Message> frames;
    std::shared_ptr<KeyProvider> keys = std::make_shared<PerIdKeyProvider>(key_from_seed(1), kIds);
    FixedSource src;
    Rig() {
        bus.subscribe([this](const Message& m) { frames.push_back(m); });
    }
    std::shared_ptr<Authenticator> signer_for(std::uint32_t id) {
        return std::make_shared<Authenticator>(
            std::make_shared<RestrictedKeyProvider>(keys, std::vector<std::uint32_t>{id}));
    }
};

}  // namespace

TEST(EcuSigning, WithoutASignerFramesCarryNoTrailer) {
    Rig rig;
    EngineECU ecu(rig.bus, rig.src);
    ecu.tick_once(0);
    ASSERT_EQ(rig.frames.size(), 1u);
    EXPECT_FALSE(rig.frames[0].auth.has_value());
}

TEST(EcuSigning, WithASignerEveryFrameCarriesAValidIncreasingTrailer) {
    Rig rig;
    EngineECU ecu(rig.bus, rig.src);
    ecu.set_signer(rig.signer_for(can_id::ENGINE_STATUS));
    Authenticator verifier(rig.keys);

    for (int i = 0; i < 5; ++i) {
        rig.now = static_cast<TimestampUs>(i) * 10'000;
        ecu.tick_once(rig.now);
    }
    ASSERT_EQ(rig.frames.size(), 5u);
    for (std::size_t i = 0; i < rig.frames.size(); ++i) {
        ASSERT_TRUE(rig.frames[i].auth.has_value());
        EXPECT_EQ(rig.frames[i].auth->counter, i + 1);
        EXPECT_TRUE(verifier.verify(rig.frames[i]) == Verdict::Accepted);
        EXPECT_EQ(rig.frames[i].sender, node::ENGINE);   // metadata survives signing
        EXPECT_EQ(rig.frames[i].timestamp_us, static_cast<TimestampUs>(i) * 10'000);
    }
}

TEST(EcuSigning, SignedFramesStillDecodeForConsumersThatIgnoreTheTrailer) {
    Rig rig;
    EngineECU ecu(rig.bus, rig.src);
    ecu.set_signer(rig.signer_for(can_id::ENGINE_STATUS));
    ecu.tick_once(0);
    const auto sig = decode_engine(rig.frames[0]);
    ASSERT_TRUE(sig.has_value());
    EXPECT_NEAR(sig->speed_kph, 120.0, 0.01);
}

TEST(EcuSigning, AnEcuWithTheWrongKeyCannotSignAndTheFailureIsCounted) {
    Rig rig;
    BrakeECU ecu(rig.bus, rig.src);
    ecu.set_signer(rig.signer_for(can_id::ENGINE_STATUS));  // holds the engine key, not the brake key
    ecu.tick_once(0);
    ecu.tick_once(10'000);
    EXPECT_EQ(rig.frames.size(), 0u);   // it must not fall back to sending unsigned
    EXPECT_EQ(ecu.tx_failures(), 2u);
}

TEST(EcuTransmitter, RedirectedFramesDoNotReachTheBusUntilDelivered) {
    Rig rig;
    EngineECU ecu(rig.bus, rig.src);
    std::vector<Message> queue;
    ecu.set_transmitter([&queue](Message m) { queue.push_back(std::move(m)); });
    ecu.tick_once(0);
    EXPECT_EQ(rig.frames.size(), 0u);
    ASSERT_EQ(queue.size(), 1u);
    EXPECT_EQ(queue[0].id, can_id::ENGINE_STATUS);
}

TEST(EcuTransmitter, SigningHappensBeforeTransmission) {
    Rig rig;
    EngineECU ecu(rig.bus, rig.src);
    ecu.set_signer(rig.signer_for(can_id::ENGINE_STATUS));
    std::vector<Message> queue;
    ecu.set_transmitter([&queue](Message m) { queue.push_back(std::move(m)); });
    ecu.tick_once(0);
    ASSERT_EQ(queue.size(), 1u);
    EXPECT_TRUE(queue[0].auth.has_value());
}
