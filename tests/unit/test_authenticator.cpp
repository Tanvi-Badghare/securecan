#include <gtest/gtest.h>

#include <limits>
#include <memory>
#include <random>
#include <set>
#include <stdexcept>
#include <thread>
#include <vector>

#include <securecan/bus/SignalCodec.hpp>
#include <securecan/security/Authenticator.hpp>
#include <securecan/security/Hmac.hpp>

using namespace securecan;

namespace {

Key counting_key() {
    Key k{};
    for (std::size_t i = 0; i < k.size(); ++i) k[i] = static_cast<std::uint8_t>(i);
    return k;
}

const std::vector<std::uint32_t> kIds = {can_id::BRAKE_STATUS, can_id::ENGINE_STATUS,
                                         can_id::STEERING_STATUS};

std::shared_ptr<KeyProvider> per_id() {
    return std::make_shared<PerIdKeyProvider>(counting_key(), kIds);
}

Message engine_frame() {
    Message m = encode(EngineSignals{12000.0, 87.5, 312.45, 7, 9});
    m.sender = 1;
    return m;
}

Message brake_frame() { return encode(BrakeSignals{87.3, true, 42}); }

/// A sender and a receiver that share keys.
struct Pair {
    std::shared_ptr<KeyProvider> keys = per_id();
    Authenticator tx{keys};
    Authenticator rx{keys};
};

}  // namespace

// ------------------------------------------------------------ happy path

TEST(Authenticator, SignedFrameVerifies) {
    Pair p;
    const auto f = p.tx.sign(engine_frame());
    ASSERT_TRUE(f.has_value());
    EXPECT_TRUE(p.rx.verify(*f) == Verdict::Accepted);
}

TEST(Authenticator, CountersStartAtOneAndIncreasePerId) {
    Pair p;
    EXPECT_EQ(p.tx.sign(engine_frame())->tag.counter, 1u);
    EXPECT_EQ(p.tx.sign(engine_frame())->tag.counter, 2u);
    EXPECT_EQ(p.tx.sign(brake_frame())->tag.counter, 1u);  // independent stream
    EXPECT_EQ(p.tx.sign(engine_frame())->tag.counter, 3u);
    EXPECT_EQ(*p.tx.last_tx_counter(can_id::ENGINE_STATUS), 3u);
}

TEST(Authenticator, TagIsTheFirstFourBytesOfHmacOverTheDocumentedInput) {
    Pair p;
    const auto f = p.tx.sign_at(engine_frame(), 5);
    ASSERT_TRUE(f.has_value());
    // Python: hmac.new(derive_key(master, 0x110), mac_input, sha256).hexdigest()[:8], computed here
    // from the same documented input with the independently verified HMAC.
    const Key k = derive_key(counting_key(), can_id::ENGINE_STATUS);
    const auto input = SecureFrame::mac_input(engine_frame(), 5);
    const Digest d = hmac_sha256(k.data(), k.size(), input.data(), input.size());
    for (std::size_t i = 0; i < kMacBytes; ++i) EXPECT_EQ(f->tag.mac[i], d[i]);
    EXPECT_EQ(f->tag.counter, 5u);
}

TEST(Authenticator, MacMatchesAnIndependentlyComputedGoldenValue) {
    // key = bytes 0..31 shared for the ID; frame E0 2E AF 07 0D 7A 00 09, counter 5.
    // Python: hmac.new(bytes(range(32)), mac_input, sha256).hexdigest()[:8] == "1c71952e"
    Authenticator a(std::make_shared<SharedKeyProvider>(counting_key(), std::vector<std::uint32_t>{can_id::ENGINE_STATUS}));
    const auto f = a.sign_at(engine_frame(), 5);
    ASSERT_TRUE(f.has_value());
    EXPECT_EQ(f->tag.mac[0], 0x1Cu);
    EXPECT_EQ(f->tag.mac[1], 0x71u);
    EXPECT_EQ(f->tag.mac[2], 0x95u);
    EXPECT_EQ(f->tag.mac[3], 0x2Eu);
}

TEST(Authenticator, SignatureIsDeterministicAndSignAtLeavesCountersAlone) {
    Pair p;
    const auto a = p.tx.sign_at(engine_frame(), 9);
    const auto b = p.tx.sign_at(engine_frame(), 9);
    EXPECT_TRUE(a->tag == b->tag);
    EXPECT_FALSE(p.tx.last_tx_counter(can_id::ENGINE_STATUS).has_value());
}

TEST(Authenticator, SignedMessageRoundTripsThroughTheBusForm) {
    Pair p;
    const Message on_bus = p.tx.sign(engine_frame())->to_message();
    ASSERT_TRUE(on_bus.auth.has_value());
    EXPECT_TRUE(p.rx.verify(on_bus) == Verdict::Accepted);
}

// ------------------------------------------------------------ tampering

TEST(Authenticator, AnyChangedByteOfTheFrameIsDetected) {
    for (std::size_t byte = 0; byte < 8; ++byte) {
        Pair p;
        auto f = *p.tx.sign(engine_frame());
        f.frame.data[byte] ^= 0x01;
        EXPECT_TRUE(p.rx.verify(f) == Verdict::BadMac);
    }
}

TEST(Authenticator, ChangingDlcOrCounterOrMacIsDetected) {
    {
        Pair p;
        auto f = *p.tx.sign(engine_frame());
        f.frame.dlc = 7;
        EXPECT_TRUE(p.rx.verify(f) == Verdict::BadMac);
    }
    {
        Pair p;
        auto f = *p.tx.sign(engine_frame());
        f.tag.counter += 1;  // try to make an old frame look newer
        EXPECT_TRUE(p.rx.verify(f) == Verdict::BadMac);
    }
    for (std::size_t i = 0; i < kMacBytes; ++i) {
        Pair p;
        auto f = *p.tx.sign(engine_frame());
        f.tag.mac[i] ^= 0x80;  // a wrong byte anywhere in the tag, first or last
        EXPECT_TRUE(p.rx.verify(f) == Verdict::BadMac);
    }
}

TEST(Authenticator, ATagCannotBeMovedOntoAnotherId) {
    Pair p;
    auto f = *p.tx.sign(engine_frame());
    f.frame.id = can_id::BRAKE_STATUS;  // same data and tag, different signal
    EXPECT_TRUE(p.rx.verify(f) == Verdict::BadMac);
}

TEST(Authenticator, AFrameSignedWithADifferentKeyIsRejected) {
    Pair p;
    Authenticator thief(std::make_shared<PerIdKeyProvider>(key_from_seed(99), kIds));
    const auto forged = thief.sign(engine_frame());
    EXPECT_TRUE(p.rx.verify(*forged) == Verdict::BadMac);
}

// --------------------------------------------------- freshness and replay

TEST(Authenticator, ReplayedFrameIsRejectedEvenThoughItsMacIsValid) {
    Pair p;
    const Message original = p.tx.sign(engine_frame())->to_message();
    EXPECT_TRUE(p.rx.verify(original) == Verdict::Accepted);
    EXPECT_TRUE(p.rx.verify(original) == Verdict::Replay);  // byte-for-byte identical
}

TEST(Authenticator, AnOlderFrameDeliveredLateIsAReplay) {
    Pair p;
    const Message first = p.tx.sign(engine_frame())->to_message();
    const Message second = p.tx.sign(engine_frame())->to_message();
    EXPECT_TRUE(p.rx.verify(second) == Verdict::Accepted);
    EXPECT_TRUE(p.rx.verify(first) == Verdict::Replay);
}

TEST(Authenticator, LostFramesAreToleratedUpToTheBound) {
    Pair p;
    for (int i = 0; i < 10; ++i) (void)p.tx.sign(engine_frame());      // 10 frames never delivered
    EXPECT_TRUE(p.rx.verify(*p.tx.sign(engine_frame())) == Verdict::Accepted);  // counter 11
}

TEST(Authenticator, AValidlySignedFrameFarAheadIsACounterJumpAndBurnsNothing) {
    Pair p;
    const auto far = p.tx.sign_at(engine_frame(), 5'000'000);
    EXPECT_TRUE(p.rx.verify(*far) == Verdict::CounterJump);
    // The sender's next genuine frame still goes through: the receiver's counter is untouched.
    EXPECT_TRUE(p.rx.verify(*p.tx.sign(engine_frame())) == Verdict::Accepted);
}

TEST(Authenticator, ABadMacNeverAdvancesTheCounter) {
    // The reason the MAC is checked BEFORE freshness is updated: an attacker with no key
    // must not be able to lock the real sender out by sending forged high counters.
    Pair p;
    ASSERT_TRUE(p.rx.verify(*p.tx.sign(engine_frame())) == Verdict::Accepted);  // counter 1
    auto forged = *p.tx.sign_at(engine_frame(), 500);
    forged.tag.mac[0] ^= 0xFF;
    EXPECT_TRUE(p.rx.verify(forged) == Verdict::BadMac);
    EXPECT_TRUE(p.rx.verify(*p.tx.sign(engine_frame())) == Verdict::Accepted);  // counter 2: still fine
    EXPECT_EQ(*p.rx.guard().last(can_id::ENGINE_STATUS), 2u);
}

TEST(Authenticator, EachReceiverTracksFreshnessIndependently) {
    Pair p;
    Authenticator second_receiver(p.keys);
    const Message m = p.tx.sign(engine_frame())->to_message();
    EXPECT_TRUE(p.rx.verify(m) == Verdict::Accepted);
    EXPECT_TRUE(second_receiver.verify(m) == Verdict::Accepted);  // its own state, its own first frame
    EXPECT_TRUE(second_receiver.verify(m) == Verdict::Replay);
}

TEST(Authenticator, ResetReceiveStateStartsANewSession) {
    Pair p;
    const Message m = p.tx.sign(engine_frame())->to_message();
    EXPECT_TRUE(p.rx.verify(m) == Verdict::Accepted);
    p.rx.reset_receive_state();
    EXPECT_TRUE(p.rx.verify(m) == Verdict::Accepted);
}

// ------------------------------------------------- other verdicts and limits

TEST(Authenticator, UnsignedAndNoKeyAndMalformed) {
    Pair p;
    EXPECT_TRUE(p.rx.verify(engine_frame()) == Verdict::Unsigned);

    Message unknown = encode(EngineSignals{});
    unknown.id = 0x7AB;
    Authenticator signer(std::make_shared<SharedKeyProvider>(counting_key(), std::vector<std::uint32_t>{0x7AB}));
    const auto f = signer.sign(unknown);
    ASSERT_TRUE(f.has_value());
    EXPECT_TRUE(p.rx.verify(*f) == Verdict::NoKey);  // the receiver holds no key for 0x7AB

    auto bad = *p.tx.sign(engine_frame());
    bad.frame.dlc = 9;
    EXPECT_TRUE(p.rx.verify(bad) == Verdict::Malformed);
    bad = *p.tx.sign(engine_frame());
    bad.frame.id = 0x800;
    EXPECT_TRUE(p.rx.verify(bad) == Verdict::Malformed);
}

TEST(Authenticator, CannotSignWithoutAKeyOrForAnInvalidFrame) {
    Authenticator engine_only(std::make_shared<RestrictedKeyProvider>(per_id(), std::vector<std::uint32_t>{can_id::ENGINE_STATUS}));
    EXPECT_TRUE(engine_only.sign(engine_frame()).has_value());
    EXPECT_FALSE(engine_only.sign(brake_frame()).has_value());  // a compromised ECU cannot sign for another ID

    Pair p;
    Message bad = engine_frame();
    bad.dlc = 12;
    EXPECT_FALSE(p.tx.sign(bad).has_value());
}

TEST(Authenticator, CounterSpaceIsNeverWrapped) {
    Pair p;
    p.tx.set_tx_counter(can_id::ENGINE_STATUS, std::numeric_limits<std::uint32_t>::max() - 1);
    const auto last = p.tx.sign(engine_frame());
    ASSERT_TRUE(last.has_value());
    EXPECT_EQ(last->tag.counter, std::numeric_limits<std::uint32_t>::max());
    EXPECT_FALSE(p.tx.sign(engine_frame()).has_value());  // refuses rather than reuse counter 0/1
    EXPECT_EQ(p.tx.counter_exhausted(), 1u);
}

TEST(Authenticator, RejectsANullKeyProvider) {
    EXPECT_THROW(Authenticator(nullptr), std::invalid_argument);
}

// ---------------------------------------------------- key separation

TEST(Authenticator, PerIdKeysStopOneIdsKeyFromForgingAnother) {
    // The attacker steals the ENGINE key and uses it to sign a BRAKE frame.
    const auto keys = per_id();
    Authenticator receiver(keys);
    Authenticator thief(std::make_shared<SharedKeyProvider>(*keys->key_for(can_id::ENGINE_STATUS),
                                                            std::vector<std::uint32_t>{can_id::BRAKE_STATUS}));
    const auto forged = thief.sign(brake_frame());
    EXPECT_TRUE(receiver.verify(*forged) == Verdict::BadMac);
}

TEST(Authenticator, ASharedKeyLetsAnyHolderForgeAnyId) {
    // Same theft, but every ID uses one key: the forgery is accepted. This is the weakness
    // the per-ID design removes.
    const Key shared = key_from_seed(5);
    const auto keys = std::make_shared<SharedKeyProvider>(shared, kIds);
    Authenticator receiver(keys);
    Authenticator thief(std::make_shared<SharedKeyProvider>(shared, std::vector<std::uint32_t>{can_id::BRAKE_STATUS}));
    EXPECT_TRUE(receiver.verify(*thief.sign(brake_frame())) == Verdict::Accepted);
}

// ------------------------------------------------------- statistics

TEST(Authenticator, VerdictsAreCounted) {
    Pair p;
    const Message ok = p.tx.sign(engine_frame())->to_message();
    (void)p.rx.verify(ok);
    (void)p.rx.verify(ok);
    (void)p.rx.verify(engine_frame());
    EXPECT_EQ(p.rx.count(Verdict::Accepted), 1u);
    EXPECT_EQ(p.rx.count(Verdict::Replay), 1u);
    EXPECT_EQ(p.rx.count(Verdict::Unsigned), 1u);
    EXPECT_EQ(p.rx.count(Verdict::BadMac), 0u);
    EXPECT_EQ(p.tx.frames_signed(), 1u);
}

TEST(Authenticator, VerdictNames) {
    EXPECT_EQ(std::string(to_string(Verdict::Accepted)), "accepted");
    EXPECT_EQ(std::string(to_string(Verdict::BadMac)), "bad_mac");
    EXPECT_EQ(std::string(to_string(Verdict::Replay)), "replay");
    EXPECT_EQ(std::string(to_string(Verdict::CounterJump)), "counter_jump");
    EXPECT_EQ(std::string(to_string(Verdict::Unsigned)), "unsigned");
}

TEST(Authenticator, BlindForgeryOfAFourByteTagFailsInPractice) {
    // A 4-byte tag means a random guess succeeds with probability 2^-32 (about 2.3e-10).
    // 200 000 fixed-seed guesses should all fail. This is a sanity check of the
    // truncation, NOT a proof: at 100 frames/s an attacker needs on the order of
    // 1.4 years on average, and at 4 000 frames/s about 12 days (docs/security_design.md).
    Pair p;
    ASSERT_TRUE(p.rx.verify(*p.tx.sign(engine_frame())) == Verdict::Accepted);
    std::mt19937_64 rng(2024);
    int accepted = 0;
    for (int i = 0; i < 200'000; ++i) {
        SecureFrame f;
        f.frame = engine_frame();
        f.tag.counter = 2;
        const std::uint64_t r = rng();
        for (std::size_t b = 0; b < kMacBytes; ++b) f.tag.mac[b] = static_cast<std::uint8_t>(r >> (8 * b));
        if (p.rx.verify(f) == Verdict::Accepted) ++accepted;
    }
    EXPECT_EQ(accepted, 0);
}

TEST(Authenticator, ConcurrentSigningNeverReusesACounter) {
    Pair p;
    std::mutex m;
    std::set<std::uint32_t> seen;
    std::vector<std::thread> threads;
    for (int t = 0; t < 4; ++t) {
        threads.emplace_back([&] {
            for (int i = 0; i < 500; ++i) {
                const auto f = p.tx.sign(engine_frame());
                std::lock_guard<std::mutex> lock(m);
                seen.insert(f->tag.counter);
            }
        });
    }
    for (auto& th : threads) th.join();
    EXPECT_EQ(seen.size(), 2000u);  // 2000 signatures, 2000 distinct counters
}
