#include <gtest/gtest.h>

#include <thread>
#include <vector>

#include <securecan/sim/BusLoadModel.hpp>

using namespace securecan;

namespace {

Message frame(std::uint32_t id, std::uint8_t dlc = 8) {
    Message m;
    m.id = id;
    m.dlc = dlc;
    return m;
}

struct Rig {
    Bus bus{[] { return TimestampUs{0}; }};
    std::vector<Message> seen;
    Rig() {
        bus.subscribe([this](const Message& m) { seen.push_back(m); });
    }
};

}  // namespace

TEST(BusLoadModel, FrameCostsFollowTheDocumentedFormula) {
    const BusLoadModel load;
    EXPECT_EQ(load.frame_bits(frame(0x100, 8)), 47u + 64u);    // classic frame, 8 data bytes
    EXPECT_EQ(load.frame_bits(frame(0x100, 4)), 47u + 32u);
    Message secured = frame(0x100, 8);
    secured.auth = AuthTag{1, {}};
    EXPECT_EQ(load.frame_bits(secured), 47u + 8u * 16u);       // 8 data + 8 trailer bytes
    EXPECT_EQ(load.budget_bits(), 5000u);                      // 500 kbit/s x 10 ms
}

TEST(BusLoadModel, UnderLoadEverythingIsAdmittedAndPublished) {
    Rig rig;
    BusLoadModel load;
    for (std::uint32_t id : {0x120u, 0x100u, 0x110u}) load.offer(frame(id));
    EXPECT_EQ(load.flush(rig.bus), 3u);
    EXPECT_EQ(rig.seen.size(), 3u);
    EXPECT_EQ(load.dropped(), 0u);
    EXPECT_NEAR(load.last_utilisation(), 3.0 * 111.0 / 5000.0, 1e-9);
}

TEST(BusLoadModel, AdmitsByPriorityLowestIdFirst) {
    Rig rig;
    BusLoadModel load;
    for (std::uint32_t id : {0x120u, 0x100u, 0x110u}) load.offer(frame(id));
    load.flush(rig.bus);
    ASSERT_EQ(rig.seen.size(), 3u);
    EXPECT_EQ(rig.seen[0].id, 0x100u);
    EXPECT_EQ(rig.seen[1].id, 0x110u);
    EXPECT_EQ(rig.seen[2].id, 0x120u);
}

TEST(BusLoadModel, EqualIdsKeepTheirArrivalOrder) {
    Rig rig;
    BusLoadModel load;
    Message a = frame(0x110);
    a.sender = 1;
    Message b = frame(0x110);
    b.sender = 200;
    load.offer(a);
    load.offer(b);
    load.flush(rig.bus);
    ASSERT_EQ(rig.seen.size(), 2u);
    EXPECT_EQ(rig.seen[0].sender, 1u);
    EXPECT_EQ(rig.seen[1].sender, 200u);
}

TEST(BusLoadModel, AFloodOfTopPriorityFramesStarvesEveryoneElse) {
    Rig rig;
    BusLoadModel load;
    for (int i = 0; i < 100; ++i) load.offer(frame(0x000));  // 100 x 111 = 11 100 bits > 5 000
    for (std::uint32_t id : {0x100u, 0x110u, 0x120u}) load.offer(frame(id));
    const std::size_t admitted = load.flush(rig.bus);

    EXPECT_EQ(admitted, 45u);  // floor(5000 / 111): the window is full of flood frames
    for (const Message& m : rig.seen) EXPECT_EQ(m.id, 0x000u);
    EXPECT_EQ(load.dropped(), 58u);
    EXPECT_EQ(load.dropped_for(0x100), 1u);
    EXPECT_EQ(load.dropped_for(0x110), 1u);
    EXPECT_EQ(load.dropped_for(0x120), 1u);
    EXPECT_GT(load.peak_demand(), 2.0);
    EXPECT_GT(load.last_utilisation(), 0.99);
}

TEST(BusLoadModel, SecuredFramesCostMoreBusTime) {
    Rig rig;
    BusLoadModel load;
    for (int i = 0; i < 40; ++i) {
        Message m = frame(0x110);
        m.auth = AuthTag{static_cast<std::uint32_t>(i + 1), {}};
        load.offer(m);
    }
    // 175 bits each: only floor(5000 / 175) = 28 of 40 fit, where 111-bit frames would fit 40.
    EXPECT_EQ(load.flush(rig.bus), 28u);
    EXPECT_EQ(load.dropped(), 12u);
}

TEST(BusLoadModel, EachFlushIsAFreshWindow) {
    Rig rig;
    BusLoadModel load;
    for (int i = 0; i < 100; ++i) load.offer(frame(0x000));
    load.flush(rig.bus);
    load.offer(frame(0x110));
    EXPECT_EQ(load.flush(rig.bus), 1u);  // the leftover flood frames were dropped, not queued
    EXPECT_EQ(load.offered(), 101u);
    EXPECT_EQ(load.admitted(), 46u);
}

TEST(BusLoadModel, EmptyFlushIsHarmless) {
    Rig rig;
    BusLoadModel load;
    EXPECT_EQ(load.flush(rig.bus), 0u);
    EXPECT_EQ(load.last_utilisation(), 0.0);
}

TEST(BusLoadModel, ConcurrentOffersAreAllCounted) {
    BusLoadModel load;
    std::vector<std::thread> threads;
    for (int t = 0; t < 4; ++t) {
        threads.emplace_back([&load] {
            for (int i = 0; i < 500; ++i) load.offer(frame(0x110));
        });
    }
    for (auto& th : threads) th.join();
    EXPECT_EQ(load.offered(), 2000u);
}
