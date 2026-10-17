#include <gtest/gtest.h>

#include <atomic>
#include <memory>
#include <stdexcept>
#include <thread>
#include <vector>

#include <securecan/bus/Bus.hpp>

using namespace securecan;

namespace {
Message frame(std::uint32_t id, std::uint8_t dlc = 0) {
    Message m;
    m.id = id;
    m.dlc = dlc;
    return m;
}
}  // namespace

TEST(Bus, DeliversToAllSubscribersInSubscriptionOrder) {
    Bus bus;
    std::vector<int> seen;
    bus.subscribe([&](const Message&) { seen.push_back(1); });
    bus.subscribe([&](const Message&) { seen.push_back(2); });
    bus.subscribe([&](const Message&) { seen.push_back(3); });

    EXPECT_TRUE(bus.publish(frame(0x100)));
    EXPECT_EQ(seen, (std::vector<int>{1, 2, 3}));
}

TEST(Bus, DeliversPayloadAndIdIntact) {
    Bus bus;
    Message got;
    bus.subscribe([&](const Message& m) { got = m; });

    Message sent = frame(0x110, 3);
    sent.data[0] = 0xDE;
    sent.data[1] = 0xAD;
    sent.data[2] = 0xBE;
    sent.sender = 7;
    bus.publish(sent);

    EXPECT_EQ(got.id, 0x110u);
    EXPECT_EQ(got.dlc, 3u);
    EXPECT_EQ(got.data[0], 0xDEu);
    EXPECT_EQ(got.data[2], 0xBEu);
    EXPECT_EQ(got.sender, 7u);
}

TEST(Bus, StampsTimestampFromBusClockAndIgnoresSenderValue) {
    TimestampUs now = 777;
    Bus bus([&] { return now; });
    std::vector<TimestampUs> stamps;
    bus.subscribe([&](const Message& m) { stamps.push_back(m.timestamp_us); });

    Message m = frame(0x100);
    m.timestamp_us = 123456;  // a sender must not be able to choose this
    bus.publish(m);
    now = 1000;
    bus.publish(m);

    EXPECT_EQ(stamps, (std::vector<TimestampUs>{777, 1000}));
}

TEST(Bus, DefaultClockIsMonotonic) {
    Bus bus;
    const TimestampUs a = bus.now_us();
    const TimestampUs b = bus.now_us();
    EXPECT_GE(b, a);
}

TEST(Bus, UnsubscribeStopsFutureDeliveries) {
    Bus bus;
    int n = 0;
    const auto id = bus.subscribe([&](const Message&) { ++n; });
    bus.publish(frame(0x100));
    EXPECT_TRUE(bus.unsubscribe(id));
    bus.publish(frame(0x100));

    EXPECT_EQ(n, 1);
    EXPECT_EQ(bus.subscriber_count(), 0u);
}

TEST(Bus, UnsubscribeUnknownIdReturnsFalse) {
    Bus bus;
    EXPECT_FALSE(bus.unsubscribe(12345));
}

TEST(Bus, RejectsEmptyHandlerAndEmptyClock) {
    Bus bus;
    EXPECT_THROW(bus.subscribe(Bus::Handler{}), std::invalid_argument);
    EXPECT_THROW(Bus(Bus::TimeSource{}), std::invalid_argument);
}

TEST(Bus, RefusesFramesThatCannotExistOnClassicCan) {
    Bus bus;
    int n = 0;
    bus.subscribe([&](const Message&) { ++n; });

    EXPECT_FALSE(bus.publish(frame(kMaxStandardId + 1)));  // 12-bit id
    EXPECT_FALSE(bus.publish(frame(0x100, 9)));            // dlc 9
    EXPECT_TRUE(bus.publish(frame(0x100, 8)));

    EXPECT_EQ(n, 1);
    EXPECT_EQ(bus.rejected_count(), 2u);
    EXPECT_EQ(bus.published_count(), 1u);
}

TEST(Bus, ThrowingHandlerDoesNotAffectOthersOrPublisher) {
    Bus bus;
    int after = 0;
    bus.subscribe([](const Message&) { throw std::runtime_error("boom"); });
    bus.subscribe([&](const Message&) { ++after; });

    EXPECT_TRUE(bus.publish(frame(0x100)));
    EXPECT_TRUE(bus.publish(frame(0x100)));

    EXPECT_EQ(after, 2);
    EXPECT_EQ(bus.handler_error_count(), 2u);
    EXPECT_EQ(bus.published_count(), 2u);
}

TEST(Bus, HandlerMayPublishWithoutDeadlock) {
    Bus bus;
    int echoes = 0;
    bus.subscribe([&](const Message& m) {
        if (m.id == 0x100) bus.publish(frame(0x200));
    });
    bus.subscribe([&](const Message& m) {
        if (m.id == 0x200) ++echoes;
    });

    bus.publish(frame(0x100));
    EXPECT_EQ(echoes, 1);
    EXPECT_EQ(bus.published_count(), 2u);
}

TEST(Bus, HandlerMayUnsubscribeItselfDuringDelivery) {
    Bus bus;
    int n = 0;
    Bus::SubscriptionId id = 0;
    id = bus.subscribe([&](const Message&) {
        ++n;
        bus.unsubscribe(id);
    });

    bus.publish(frame(0x100));
    bus.publish(frame(0x100));
    EXPECT_EQ(n, 1);
}

TEST(Bus, HandlerMayUnsubscribeALaterSubscriberBeforeItIsCalled) {
    Bus bus;
    int second = 0;
    Bus::SubscriptionId second_id = 0;
    bus.subscribe([&](const Message&) { bus.unsubscribe(second_id); });
    second_id = bus.subscribe([&](const Message&) { ++second; });

    bus.publish(frame(0x100));
    EXPECT_EQ(second, 0);  // the active flag stops deliveries from an existing snapshot
}

TEST(Bus, PublishedCountCountsAcceptedFramesOnly) {
    Bus bus;
    for (int i = 0; i < 5; ++i) bus.publish(frame(0x100));
    bus.publish(frame(0xFFF));
    EXPECT_EQ(bus.published_count(), 5u);
}

TEST(Bus, ConcurrentPublishersLoseNothing) {
    Bus bus;
    std::atomic<int> n{0};
    bus.subscribe([&](const Message&) { ++n; });

    constexpr int kThreads = 4;
    constexpr int kPerThread = 2000;
    std::vector<std::thread> threads;
    for (int t = 0; t < kThreads; ++t) {
        threads.emplace_back([&] {
            for (int i = 0; i < kPerThread; ++i) bus.publish(frame(0x100));
        });
    }
    for (auto& th : threads) th.join();

    EXPECT_EQ(n.load(), kThreads * kPerThread);
    EXPECT_EQ(bus.published_count(), static_cast<std::uint64_t>(kThreads * kPerThread));
}

TEST(Bus, SubscribingWhilePublishingIsSafe) {
    Bus bus;
    std::atomic<bool> stop{false};
    std::atomic<int> base{0};
    bus.subscribe([&](const Message&) { ++base; });

    std::thread publisher([&] {
        while (!stop.load()) bus.publish(frame(0x100));
    });
    // Make sure the publisher is really running before we start churning subscribers.
    while (base.load() == 0) std::this_thread::yield();

    std::vector<Bus::SubscriptionId> ids;
    for (int i = 0; i < 200; ++i) ids.push_back(bus.subscribe([](const Message&) {}));
    for (const auto id : ids) bus.unsubscribe(id);
    stop.store(true);
    publisher.join();

    EXPECT_GT(base.load(), 0);
    EXPECT_EQ(bus.subscriber_count(), 1u);
}
