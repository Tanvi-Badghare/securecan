#include <gtest/gtest.h>

#include <memory>
#include <stdexcept>
#include <vector>

#include <securecan/attack/AttackerNode.hpp>
#include <securecan/attack/Flood.hpp>
#include <securecan/attack/Injection.hpp>
#include <securecan/attack/Replay.hpp>
#include <securecan/bus/SignalCodec.hpp>

using namespace securecan;

namespace {

constexpr TimestampUs kStep = 10'000;
const std::vector<std::uint32_t> kIds = {can_id::BRAKE_STATUS, can_id::ENGINE_STATUS,
                                         can_id::STEERING_STATUS};

struct Rig {
    TimestampUs now = 0;
    Bus bus{[this] { return now; }};
    AttackerNode attacker{bus};
    std::vector<Message> seen;
    Rig() {
        bus.subscribe([this](const Message& m) { seen.push_back(m); });
    }
    std::size_t from_attacker() const {
        std::size_t n = 0;
        for (const auto& m : seen) {
            if (m.sender == node::ATTACKER) ++n;
        }
        return n;
    }
};

Message genuine_engine(std::uint32_t counter) {
    Message m = encode(EngineSignals{9000.0, 50.0, 200.0, 5, 0});
    m.sender = node::ENGINE;
    m.auth = AuthTag{counter, {1, 2, 3, 4}};
    return m;
}

InjectionConfig brake_off_config() {
    InjectionConfig c;
    c.start_us = 100'000;
    c.end_us = 200'000;
    c.make_frame = [](TimestampUs) { return encode(BrakeSignals{0.0, false, 0}); };
    return c;
}

}  // namespace

// ---------------------------------------------------------- AttackerNode

TEST(AttackerNode, MarksItsOwnFramesAsGroundTruth) {
    Rig rig;
    Message m = encode(EngineSignals{});
    m.sender = node::ENGINE;  // a lie: the attacker overwrites it
    rig.attacker.send(m);
    ASSERT_EQ(rig.seen.size(), 1u);
    EXPECT_EQ(rig.seen[0].sender, node::ATTACKER);
    EXPECT_EQ(rig.attacker.frames_sent(), 1u);
}

TEST(AttackerNode, SniffsOthersButNotItself) {
    Rig rig;
    rig.attacker.start_sniffing();
    rig.bus.publish(genuine_engine(5));
    rig.attacker.send(encode(BrakeSignals{}));
    const auto captured = rig.attacker.captured();
    ASSERT_EQ(captured.size(), 1u);
    EXPECT_EQ(captured[0].id, can_id::ENGINE_STATUS);
    EXPECT_TRUE(captured[0].auth.has_value());  // trailer captured verbatim
}

TEST(AttackerNode, LearnsTheNewestCounterOnEachId) {
    Rig rig;
    rig.attacker.start_sniffing();
    EXPECT_FALSE(rig.attacker.last_seen_counter(can_id::ENGINE_STATUS).has_value());
    rig.bus.publish(genuine_engine(5));
    rig.bus.publish(genuine_engine(6));
    EXPECT_EQ(*rig.attacker.last_seen_counter(can_id::ENGINE_STATUS), 6u);
    EXPECT_FALSE(rig.attacker.last_seen_counter(can_id::BRAKE_STATUS).has_value());
}

TEST(AttackerNode, SniffingIsBoundedAndStopsOnDestruction) {
    Rig rig;
    rig.attacker.start_sniffing(3);
    for (int i = 1; i <= 10; ++i) rig.bus.publish(genuine_engine(static_cast<std::uint32_t>(i)));
    EXPECT_EQ(rig.attacker.captured().size(), 3u);

    const std::size_t before = rig.bus.subscriber_count();
    {
        AttackerNode extra(rig.bus);
        extra.start_sniffing();
        EXPECT_EQ(rig.bus.subscriber_count(), before + 1);
    }
    EXPECT_EQ(rig.bus.subscriber_count(), before);
}

TEST(AttackerNode, TransmitterRedirectsInsteadOfPublishing) {
    Rig rig;
    std::vector<Message> queue;
    rig.attacker.set_transmitter([&queue](Message m) { queue.push_back(std::move(m)); });
    rig.attacker.send(encode(EngineSignals{}));
    EXPECT_EQ(rig.seen.size(), 0u);
    EXPECT_EQ(queue.size(), 1u);
}

// ------------------------------------------------------------- Injection

TEST(Injection, SendsOneFramePerStepOnlyInsideItsWindow) {
    Rig rig;
    Injection inj(brake_off_config());
    for (TimestampUs t = 0; t < 400'000; t += kStep) {
        rig.now = t;
        inj.tick(t, rig.attacker);
    }
    EXPECT_EQ(inj.frames_sent(), 10u);  // 100..190 ms
    EXPECT_EQ(rig.from_attacker(), 10u);
    EXPECT_EQ(rig.seen.front().timestamp_us, 100'000u);
    EXPECT_EQ(rig.seen.back().timestamp_us, 190'000u);
}

TEST(Injection, HonoursALongerPeriod) {
    Rig rig;
    InjectionConfig c = brake_off_config();
    c.period_us = 30'000;
    Injection inj(c);
    for (TimestampUs t = 0; t < 400'000; t += kStep) {
        rig.now = t;
        inj.tick(t, rig.attacker);
    }
    EXPECT_EQ(inj.frames_sent(), 4u);  // 100, 130, 160, 190 ms
}

TEST(Injection, PlainModeSendsNoTrailer) {
    Rig rig;
    Injection inj(brake_off_config());
    rig.now = 100'000;
    inj.tick(100'000, rig.attacker);
    ASSERT_EQ(rig.seen.size(), 1u);
    EXPECT_FALSE(rig.seen[0].auth.has_value());
    EXPECT_EQ(rig.seen[0].id, can_id::BRAKE_STATUS);
}

TEST(Injection, BlindForgeryAimsAheadOfTheCountersItSniffed) {
    Rig rig;
    rig.attacker.start_sniffing();
    Message real = encode(BrakeSignals{150.0, true, 0});
    real.sender = node::BRAKE;
    real.auth = AuthTag{40, {9, 9, 9, 9}};
    rig.bus.publish(real);

    InjectionConfig c = brake_off_config();
    c.auth = AuthMode::BogusMac;
    c.counter_lead = 3;
    Injection inj(c);
    rig.now = 100'000;
    inj.tick(100'000, rig.attacker);

    ASSERT_EQ(rig.seen.size(), 2u);
    ASSERT_TRUE(rig.seen[1].auth.has_value());
    EXPECT_EQ(rig.seen[1].auth->counter, 43u);  // 40 + lead 3
}

TEST(Injection, BogusMacsAreReproducibleForAFixedSeed) {
    auto run = [](std::uint64_t seed) {
        Rig rig;
        InjectionConfig c = brake_off_config();
        c.auth = AuthMode::BogusMac;
        c.seed = seed;
        Injection inj(c);
        for (TimestampUs t = 100'000; t < 150'000; t += kStep) {
            rig.now = t;
            inj.tick(t, rig.attacker);
        }
        std::vector<std::array<std::uint8_t, kMacBytes>> macs;
        for (const auto& m : rig.seen) macs.push_back(m.auth->mac);
        return macs;
    };
    EXPECT_TRUE(run(7) == run(7));
    EXPECT_FALSE(run(7) == run(8));
}

TEST(Injection, SignedModeNeedsAKeyForTheIdItForges) {
    const auto keys = std::make_shared<PerIdKeyProvider>(key_from_seed(1), kIds);
    Rig rig;
    rig.attacker.start_sniffing();

    // Holds only the ENGINE key but wants to forge BRAKE frames: nothing can be produced.
    InjectionConfig c = brake_off_config();
    c.auth = AuthMode::Signed;
    c.signer = std::make_shared<Authenticator>(
        std::make_shared<RestrictedKeyProvider>(keys, std::vector<std::uint32_t>{can_id::ENGINE_STATUS}));
    Injection inj(c);
    rig.now = 100'000;
    inj.tick(100'000, rig.attacker);
    EXPECT_EQ(rig.from_attacker(), 0u);
    EXPECT_EQ(inj.sign_denied(), 1u);
    EXPECT_EQ(inj.frames_sent(), 0u);
}

TEST(Injection, SignedModeWithTheRightKeyProducesAFrameTheVerifierAccepts) {
    const auto keys = std::make_shared<PerIdKeyProvider>(key_from_seed(1), kIds);
    Rig rig;
    InjectionConfig c = brake_off_config();
    c.auth = AuthMode::Signed;
    c.signer = std::make_shared<Authenticator>(keys);  // a thief holding the brake key
    Injection inj(c);
    rig.now = 100'000;
    inj.tick(100'000, rig.attacker);

    ASSERT_EQ(rig.seen.size(), 1u);
    Authenticator verifier(keys);
    EXPECT_TRUE(verifier.verify(rig.seen[0]) == Verdict::Accepted);
}

TEST(Injection, RejectsBadConfiguration) {
    InjectionConfig no_frame;
    EXPECT_THROW(Injection{no_frame}, std::invalid_argument);

    InjectionConfig zero_period = brake_off_config();
    zero_period.period_us = 0;
    EXPECT_THROW(Injection{zero_period}, std::invalid_argument);

    InjectionConfig no_signer = brake_off_config();
    no_signer.auth = AuthMode::Signed;
    EXPECT_THROW(Injection{no_signer}, std::invalid_argument);
}

// ---------------------------------------------------------------- Replay

TEST(ReplayAttack, ReplaysOnlyTheRequestedIdAndWindowVerbatimWithOriginalSpacing) {
    Rig rig;
    rig.attacker.start_sniffing();
    // Record window 100..300 ms: engine frames every 50 ms, brake frames mixed in.
    for (TimestampUs t = 0; t < 500'000; t += 50'000) {
        rig.now = t;
        rig.bus.publish(genuine_engine(static_cast<std::uint32_t>(t / 50'000 + 1)));
        Message b = encode(BrakeSignals{});
        b.sender = node::BRAKE;
        rig.bus.publish(b);
    }
    rig.seen.clear();

    ReplayAttackConfig cfg;
    cfg.id = can_id::ENGINE_STATUS;
    cfg.record_start_us = 100'000;
    cfg.record_end_us = 300'000;
    cfg.replay_start_us = 1'000'000;
    ReplayAttack replay(cfg);

    for (TimestampUs t = 900'000; t < 1'400'000; t += kStep) {
        rig.now = t;
        replay.tick(t, rig.attacker);
    }
    EXPECT_EQ(replay.frames_recorded(), 4u);  // engine frames at 100, 150, 200, 250 ms
    ASSERT_EQ(rig.seen.size(), 4u);
    for (const auto& m : rig.seen) EXPECT_EQ(m.id, can_id::ENGINE_STATUS);

    // Same counters as the originals (t/50 ms + 1 = 3, 4, 5, 6), trailers verbatim.
    EXPECT_EQ(rig.seen[0].auth->counter, 3u);
    EXPECT_EQ(rig.seen[3].auth->counter, 6u);
    EXPECT_TRUE((rig.seen[0].auth->mac == std::array<std::uint8_t, kMacBytes>{1, 2, 3, 4}));
    // Original spacing of 50 ms is preserved: replay times 1000, 1050, 1100, 1150 ms.
    EXPECT_EQ(rig.seen[0].timestamp_us, 1'000'000u);
    EXPECT_EQ(rig.seen[1].timestamp_us, 1'050'000u);
    EXPECT_EQ(rig.seen[3].timestamp_us, 1'150'000u);
    EXPECT_EQ(rig.from_attacker(), 4u);
}

TEST(ReplayAttack, SendsNothingBeforeTheReplayStartsAndNothingIfItRecordedNothing) {
    Rig rig;
    ReplayAttackConfig cfg;
    cfg.record_start_us = 0;
    cfg.record_end_us = 100'000;
    cfg.replay_start_us = 500'000;
    ReplayAttack replay(cfg);  // the attacker never started sniffing
    for (TimestampUs t = 0; t < 1'000'000; t += kStep) {
        rig.now = t;
        replay.tick(t, rig.attacker);
    }
    EXPECT_EQ(replay.frames_sent(), 0u);
    EXPECT_EQ(rig.seen.size(), 0u);
}

TEST(ReplayAttack, EndTimeFollowsTheRecordingLength) {
    ReplayAttackConfig cfg;
    cfg.record_start_us = 1'000'000;
    cfg.record_end_us = 2'000'000;
    cfg.replay_start_us = 6'200'000;
    const ReplayAttack replay(cfg);
    EXPECT_EQ(replay.start_us(), 6'200'000u);
    EXPECT_EQ(replay.end_us(), 7'200'000u);
}

TEST(ReplayAttack, RejectsNonsenseWindows) {
    ReplayAttackConfig empty_window;
    empty_window.record_start_us = 100;
    empty_window.record_end_us = 100;
    empty_window.replay_start_us = 200;
    EXPECT_THROW(ReplayAttack{empty_window}, std::invalid_argument);

    ReplayAttackConfig replay_before_recorded;
    replay_before_recorded.record_start_us = 0;
    replay_before_recorded.record_end_us = 1000;
    replay_before_recorded.replay_start_us = 500;
    EXPECT_THROW(ReplayAttack{replay_before_recorded}, std::invalid_argument);
}

// ----------------------------------------------------------------- Flood

TEST(Flood, SendsTheConfiguredBurstEveryStepInsideItsWindow) {
    Rig rig;
    FloodConfig cfg;
    cfg.start_us = 100'000;
    cfg.end_us = 130'000;
    cfg.frames_per_step = 50;
    Flood flood(cfg);
    for (TimestampUs t = 0; t < 300'000; t += kStep) {
        rig.now = t;
        flood.tick(t, rig.attacker);
    }
    EXPECT_EQ(flood.frames_sent(), 150u);  // 3 steps x 50
    ASSERT_FALSE(rig.seen.empty());
    EXPECT_EQ(rig.seen[0].id, 0x000u);
    EXPECT_EQ(rig.seen[0].dlc, 8u);
    EXPECT_EQ(rig.from_attacker(), 150u);
}
