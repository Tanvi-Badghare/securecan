#include <gtest/gtest.h>

#include <memory>
#include <stdexcept>
#include <vector>

#include <securecan/bus/SignalCodec.hpp>
#include <securecan/security/SecureReceiver.hpp>

using namespace securecan;

namespace {

const std::vector<std::uint32_t> kIds = {can_id::BRAKE_STATUS, can_id::ENGINE_STATUS,
                                         can_id::STEERING_STATUS};

struct Rig {
    TimestampUs now = 0;
    Bus bus{[this] { return now; }};
    std::shared_ptr<KeyProvider> keys = std::make_shared<PerIdKeyProvider>(key_from_seed(1), kIds);
    Authenticator signer{keys};
    std::shared_ptr<Authenticator> verifier = std::make_shared<Authenticator>(keys);
    std::vector<Message> accepted;
    std::vector<Decision> decisions;

    void wire(SecureReceiver& r) {
        r.set_accepted_sink([this](const Message& m) { accepted.push_back(m); });
        r.set_decision_observer([this](const Decision& d) { decisions.push_back(d); });
    }
    Message signed_engine(NodeId sender = node::ENGINE) {
        Message m = encode(EngineSignals{9000.0, 50.0, 200.0, 5, 0});
        m.sender = sender;
        return signer.sign(m)->to_message();
    }
};

}  // namespace

TEST(SecureReceiver, ForwardsOnlyAcceptedFramesToTheSink) {
    Rig rig;
    SecureReceiver rx(rig.bus, rig.verifier);
    rig.wire(rx);

    const Message good = rig.signed_engine();
    rig.bus.publish(good);
    rig.bus.publish(encode(EngineSignals{}));  // unsigned
    Message forged = rig.signed_engine();
    forged.data[4] ^= 0x10;                    // tampered after signing
    rig.bus.publish(forged);

    EXPECT_EQ(rig.accepted.size(), 1u);
    EXPECT_EQ(rx.accepted(), 1u);
    EXPECT_EQ(rx.rejected(), 2u);
    ASSERT_EQ(rig.decisions.size(), 3u);
    EXPECT_TRUE(rig.decisions[0].verdict == Verdict::Accepted);
    EXPECT_TRUE(rig.decisions[1].verdict == Verdict::Unsigned);
    EXPECT_TRUE(rig.decisions[2].verdict == Verdict::BadMac);
}

TEST(SecureReceiver, RejectsAReplayedFrame) {
    Rig rig;
    SecureReceiver rx(rig.bus, rig.verifier);
    rig.wire(rx);
    const Message m = rig.signed_engine();
    rig.bus.publish(m);
    rig.bus.publish(m);
    EXPECT_EQ(rx.accepted(), 1u);
    EXPECT_TRUE(rig.decisions[1].verdict == Verdict::Replay);
}

TEST(SecureReceiver, PermissiveModePassesUnsignedFramesButStillChecksSignedOnes) {
    Rig rig;
    ReceiverConfig cfg;
    cfg.require_auth = false;
    SecureReceiver rx(rig.bus, rig.verifier, cfg);
    rig.wire(rx);

    rig.bus.publish(encode(EngineSignals{}));  // legacy unsigned: passes
    Message forged = rig.signed_engine();
    forged.data[0] ^= 1;
    rig.bus.publish(forged);                   // claims to be signed and is not: rejected

    EXPECT_EQ(rx.passed_unsigned(), 1u);
    EXPECT_EQ(rx.rejected(), 1u);
    EXPECT_EQ(rig.accepted.size(), 1u);
}

TEST(SecureReceiver, TheVerdictNeverDependsOnTheSenderField) {
    // The same traffic, with every frame claiming a different origin, must be judged identically.
    std::vector<Verdict> verdicts[2];
    for (int variant = 0; variant < 2; ++variant) {
        Rig rig;
        SecureReceiver rx(rig.bus, rig.verifier);
        rig.wire(rx);
        const NodeId claim = variant == 0 ? node::ENGINE : node::ATTACKER;
        const Message good = rig.signed_engine(claim);
        Message forged = rig.signed_engine(claim);
        forged.data[1] ^= 1;
        Message unsigned_frame = encode(EngineSignals{});
        unsigned_frame.sender = claim;
        rig.bus.publish(good);
        rig.bus.publish(good);
        rig.bus.publish(forged);
        rig.bus.publish(unsigned_frame);
        for (const auto& d : rig.decisions) verdicts[variant].push_back(d.verdict);
    }
    ASSERT_EQ(verdicts[0].size(), 4u);
    EXPECT_TRUE(verdicts[0] == verdicts[1]);
}

TEST(SecureReceiver, DecisionsCarryGroundTruthForTheHarness) {
    Rig rig;
    SecureReceiver rx(rig.bus, rig.verifier);
    rig.wire(rx);
    rig.now = 4242;
    rig.bus.publish(rig.signed_engine(node::ATTACKER));
    ASSERT_EQ(rig.decisions.size(), 1u);
    EXPECT_EQ(rig.decisions[0].true_sender, node::ATTACKER);
    EXPECT_EQ(rig.decisions[0].id, can_id::ENGINE_STATUS);
    EXPECT_EQ(rig.decisions[0].t_us, 4242u);
}

TEST(SecureReceiver, UnsubscribesOnDestructionAndRejectsANullVerifier) {
    Rig rig;
    {
        SecureReceiver rx(rig.bus, rig.verifier);
        EXPECT_EQ(rig.bus.subscriber_count(), 1u);
    }
    EXPECT_EQ(rig.bus.subscriber_count(), 0u);
    EXPECT_THROW(SecureReceiver(rig.bus, nullptr), std::invalid_argument);
}
