#include <gtest/gtest.h>

#include <atomic>
#include <limits>
#include <string>
#include <thread>
#include <vector>

#include <securecan/security/ReplayGuard.hpp>

using namespace securecan;

TEST(ReplayGuard, FirstCounterOfASessionIsOne) {
    ReplayGuard g;
    EXPECT_EQ(g.check(0x110, 1), Freshness::Fresh);
    EXPECT_EQ(g.check(0x110, 0), Freshness::Replayed);  // 0 is not a legal first counter
    EXPECT_FALSE(g.last(0x110).has_value());
}

TEST(ReplayGuard, AcceptsStrictlyIncreasingCountersAndRejectsEverythingElse) {
    ReplayGuard g;
    EXPECT_EQ(g.check_and_commit(0x110, 1), Freshness::Fresh);
    EXPECT_EQ(g.check_and_commit(0x110, 2), Freshness::Fresh);
    EXPECT_EQ(g.check_and_commit(0x110, 2), Freshness::Replayed);  // duplicate
    EXPECT_EQ(g.check_and_commit(0x110, 1), Freshness::Replayed);  // old
    EXPECT_EQ(g.check_and_commit(0x110, 3), Freshness::Fresh);
    EXPECT_EQ(*g.last(0x110), 3u);
}

TEST(ReplayGuard, ToleratesLostFramesUpToTheJumpBound) {
    ReplayGuard g(10);
    g.check_and_commit(0x110, 1);
    EXPECT_EQ(g.check(0x110, 11), Freshness::Fresh);        // last + 10: exactly allowed
    EXPECT_EQ(g.check(0x110, 12), Freshness::TooFarAhead);  // last + 11: one too far
}

TEST(ReplayGuard, TheFirstFrameIsBoundedToo) {
    ReplayGuard g(1000);
    EXPECT_EQ(g.check(0x110, 1000), Freshness::Fresh);
    EXPECT_EQ(g.check(0x110, 1001), Freshness::TooFarAhead);
    // A frame recorded deep into an earlier session must not slip in as "first".
    EXPECT_EQ(g.check(0x110, 50'000), Freshness::TooFarAhead);
}

TEST(ReplayGuard, ARejectedJumpLeavesTheStateAlone) {
    ReplayGuard g(10);
    g.check_and_commit(0x110, 5);
    EXPECT_EQ(g.check_and_commit(0x110, 0xFFFFFFF0u), Freshness::TooFarAhead);
    EXPECT_EQ(*g.last(0x110), 5u);                                // not burnt
    EXPECT_EQ(g.check_and_commit(0x110, 6), Freshness::Fresh);    // the real sender carries on
}

TEST(ReplayGuard, IdsAreIndependent) {
    ReplayGuard g;
    g.check_and_commit(0x110, 1);
    g.check_and_commit(0x110, 2);
    EXPECT_EQ(g.check(0x100, 1), Freshness::Fresh);  // brake stream is untouched by engine's
    EXPECT_FALSE(g.last(0x100).has_value());
}

TEST(ReplayGuard, CheckNeverChangesStateAndCommitNeverMovesBackwards) {
    ReplayGuard g;
    EXPECT_EQ(g.check(0x110, 1), Freshness::Fresh);
    EXPECT_EQ(g.check(0x110, 1), Freshness::Fresh);  // still fresh: nothing was recorded
    g.commit(0x110, 7);
    g.commit(0x110, 3);                               // late commit must not rewind
    EXPECT_EQ(*g.last(0x110), 7u);
}

TEST(ReplayGuard, NoOverflowNearTheTopOfTheCounterSpace) {
    ReplayGuard g(1000);
    g.commit(0x110, 0xFFFFFFF0u);
    EXPECT_EQ(g.check(0x110, 0xFFFFFFFFu), Freshness::Fresh);  // +15
    EXPECT_EQ(g.check(0x110, 5), Freshness::Replayed);         // a wrapped value is NOT "ahead"
}

TEST(ReplayGuard, ResetStartsANewSession) {
    ReplayGuard g;
    g.check_and_commit(0x110, 1);
    g.check_and_commit(0x110, 2);
    g.reset();
    EXPECT_EQ(g.check(0x110, 1), Freshness::Fresh);
}

TEST(ReplayGuard, MoveKeepsStateAndBound) {
    ReplayGuard a(7);
    a.check_and_commit(0x110, 3);
    ReplayGuard b(std::move(a));
    EXPECT_EQ(b.max_forward_jump(), 7u);
    EXPECT_EQ(*b.last(0x110), 3u);
}

TEST(ReplayGuard, ConcurrentCheckAndCommitIsRaceFree) {
    ReplayGuard g(1'000'000);
    constexpr std::uint32_t kN = 20000;
    std::vector<std::thread> threads;
    std::atomic<int> fresh{0};
    for (int t = 0; t < 4; ++t) {
        threads.emplace_back([&] {
            for (std::uint32_t c = 1; c <= kN; ++c) {
                if (g.check_and_commit(0x110, c) == Freshness::Fresh) ++fresh;
            }
        });
    }
    for (auto& th : threads) th.join();
    EXPECT_EQ(*g.last(0x110), kN);  // the highest counter always wins
    // Counters only ever move forward, so each value can be accepted at most once
    // across all threads. (How many are accepted depends on thread interleaving.)
    EXPECT_GE(fresh.load(), 1);
    EXPECT_LE(fresh.load(), static_cast<int>(kN));
}

TEST(ReplayGuard, FreshnessNames) {
    EXPECT_EQ(std::string(to_string(Freshness::Fresh)), "fresh");
    EXPECT_EQ(std::string(to_string(Freshness::Replayed)), "replayed");
    EXPECT_EQ(std::string(to_string(Freshness::TooFarAhead)), "too_far_ahead");
}
