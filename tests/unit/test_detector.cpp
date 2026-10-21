#include <gtest/gtest.h>

#include <atomic>
#include <memory>
#include <stdexcept>
#include <thread>
#include <vector>

#include <securecan/bus/Bus.hpp>
#include <securecan/detection/Detector.hpp>
#include <securecan/detection/Sustained.hpp>

using namespace securecan;

namespace {

Message frame(std::uint32_t id, TimestampUs t = 0) {
    Message m;
    m.id = id;
    m.timestamp_us = t;
    return m;
}

/// Raises one alert (named `alert_name`) for every frame with `trigger_id`.
class ScriptedRule final : public Rule {
public:
    ScriptedRule(std::uint32_t trigger_id, std::string alert_name)
        : trigger_id_(trigger_id), alert_name_(std::move(alert_name)) {}
    const char* name() const noexcept override { return "scripted"; }
    void on_message(const Message& m, std::vector<Alert>& out) override {
        ++seen;
        if (m.id != trigger_id_) return;
        Alert a;
        a.t_us = m.timestamp_us;
        a.rule = alert_name_;
        a.id = m.id;
        a.detail = "scripted";
        out.push_back(a);
    }
    void reset() override {
        seen = 0;
        ++resets;
    }
    int seen = 0;
    int resets = 0;

private:
    std::uint32_t trigger_id_;
    std::string alert_name_;
};

class ThrowingRule final : public Rule {
public:
    const char* name() const noexcept override { return "throwing"; }
    void on_message(const Message&, std::vector<Alert>&) override {
        throw std::runtime_error("bug in a rule");
    }
    void reset() override {}
};

}  // namespace

// ------------------------------------------------------------------ Alert

TEST(Alert, SeverityNames) {
    EXPECT_EQ(std::string(to_string(Severity::Info)), "info");
    EXPECT_EQ(std::string(to_string(Severity::Warning)), "warning");
    EXPECT_EQ(std::string(to_string(Severity::Critical)), "critical");
}

TEST(Alert, JsonMatchesGoldenFormat) {
    Alert a;
    a.t_us = 6100000;
    a.rule = "speed_slew";
    a.severity = Severity::Critical;
    a.id = 0x110;
    a.detail = "speed fell 100.0 km/h in 10.00 ms";
    EXPECT_EQ(to_json(a),
              R"({"t_us":6100000,"rule":"speed_slew","severity":"critical","id":"0x110",)"
              R"("detail":"speed fell 100.0 km/h in 10.00 ms"})");
}

TEST(Alert, JsonEscapesQuotesBackslashesAndControlCharacters) {
    Alert a;
    a.rule = "r";
    a.detail = "say \"hi\" \\ done\nnext\ttab\x01";
    const std::string json = to_json(a);
    EXPECT_NE(json.find(R"(say \"hi\" \\ done\nnext\ttab\u0001)"), std::string::npos);
    EXPECT_EQ(json.find('\n'), std::string::npos);  // one line, always
}

// -------------------------------------------------------------- Sustained

TEST(Sustained, FiresOncePerEpisodeAtTheThreshold) {
    Sustained s(300);
    EXPECT_FALSE(s.update(true, 1000));
    EXPECT_FALSE(s.update(true, 1299));
    EXPECT_TRUE(s.update(true, 1300));    // exactly min duration
    EXPECT_FALSE(s.update(true, 1400));   // already fired in this episode
    EXPECT_FALSE(s.update(true, 5000));
}

TEST(Sustained, ReArmsWhenTheConditionClears) {
    Sustained s(100);
    s.update(true, 0);
    EXPECT_TRUE(s.update(true, 100));
    EXPECT_FALSE(s.update(false, 150));
    EXPECT_FALSE(s.update(true, 200));    // new episode starts here
    EXPECT_FALSE(s.update(true, 299));
    EXPECT_TRUE(s.update(true, 300));
}

TEST(Sustained, BriefConditionNeverFires) {
    Sustained s(300);
    for (TimestampUs t = 0; t < 250; t += 10) EXPECT_FALSE(s.update(true, t));
    EXPECT_FALSE(s.update(false, 250));
    for (TimestampUs t = 260; t < 500; t += 10) EXPECT_FALSE(s.update(true, t));
}

TEST(Sustained, ZeroDurationFiresImmediatelyAndResetForgets) {
    Sustained s(0);
    EXPECT_TRUE(s.update(true, 7));
    s.reset();
    EXPECT_FALSE(s.active());
    EXPECT_TRUE(s.update(true, 9));
}

TEST(Sustained, TimeGoingBackwardsNeverFires) {
    Sustained s(100);
    s.update(true, 1000);
    EXPECT_FALSE(s.update(true, 500));  // late frame: elapsed would underflow
}

// --------------------------------------------------------------- Detector

TEST(Detector, RejectsNullRule) {
    Detector d;
    EXPECT_THROW(d.add_rule(nullptr), std::invalid_argument);
}

TEST(Detector, EveryRuleSeesEveryFrame) {
    Detector d;
    auto a = std::make_unique<ScriptedRule>(0x100, "a");
    auto b = std::make_unique<ScriptedRule>(0x110, "b");
    ScriptedRule* pa = a.get();
    ScriptedRule* pb = b.get();
    d.add_rule(std::move(a));
    d.add_rule(std::move(b));

    d.process(frame(0x100));
    d.process(frame(0x110));
    d.process(frame(0x120));
    EXPECT_EQ(pa->seen, 3);
    EXPECT_EQ(pb->seen, 3);
    EXPECT_EQ(d.messages_seen(), 3u);
    EXPECT_EQ(d.alert_count(), 2u);
}

TEST(Detector, AlertsAreStoredInOrderWithTheirFields) {
    Detector d;
    d.add_rule(std::make_unique<ScriptedRule>(0x100, "first"));
    d.add_rule(std::make_unique<ScriptedRule>(0x110, "second"));
    d.process(frame(0x100, 1000));
    d.process(frame(0x110, 2000));

    const auto alerts = d.alerts();
    ASSERT_EQ(alerts.size(), 2u);
    EXPECT_EQ(alerts[0].rule, "first");
    EXPECT_EQ(alerts[0].t_us, 1000u);
    EXPECT_EQ(alerts[0].id, 0x100u);
    EXPECT_EQ(alerts[1].rule, "second");
    EXPECT_EQ(alerts[1].t_us, 2000u);
}

TEST(Detector, AttachedToABusItReceivesEveryFrameAndUnsubscribesOnDestruction) {
    Bus bus;
    {
        Detector d(bus);
        auto rule = std::make_unique<ScriptedRule>(0x100, "r");
        d.add_rule(std::move(rule));
        bus.publish(frame(0x100));
        bus.publish(frame(0x110));
        EXPECT_EQ(d.messages_seen(), 2u);
        EXPECT_EQ(d.alert_count(), 1u);
        EXPECT_EQ(bus.subscriber_count(), 1u);
    }
    EXPECT_EQ(bus.subscriber_count(), 0u);
    EXPECT_TRUE(bus.publish(frame(0x100)));  // must not touch the dead detector
}

TEST(Detector, CooldownSuppressesRepeatsPerRuleAndIdButNeverTheFirst) {
    DetectorConfig cfg;
    cfg.cooldown_us = 100'000;
    Detector d(cfg);
    d.add_rule(std::make_unique<ScriptedRule>(0x110, "r"));

    d.process(frame(0x110, 1'000'000));   // first: kept
    d.process(frame(0x110, 1'050'000));   // 50 ms later: suppressed
    d.process(frame(0x110, 1'099'999));   // still inside the window
    d.process(frame(0x110, 1'100'000));   // exactly one cooldown after the kept alert: kept
    EXPECT_EQ(d.alert_count(), 2u);
    EXPECT_EQ(d.alerts_suppressed(), 2u);
}

TEST(Detector, CooldownIsPerRuleAndPerId) {
    Detector d;  // default cooldown 100 ms
    d.add_rule(std::make_unique<ScriptedRule>(0x110, "a"));
    d.add_rule(std::make_unique<ScriptedRule>(0x110, "b"));   // different rule name, same id
    d.add_rule(std::make_unique<ScriptedRule>(0x100, "a"));   // same rule name, different id
    d.process(frame(0x110, 5));
    d.process(frame(0x100, 5));
    EXPECT_EQ(d.alert_count(), 3u);
    EXPECT_EQ(d.alerts_suppressed(), 0u);
}

TEST(Detector, ZeroCooldownDisablesSuppression) {
    DetectorConfig cfg;
    cfg.cooldown_us = 0;
    Detector d(cfg);
    d.add_rule(std::make_unique<ScriptedRule>(0x110, "r"));
    for (int i = 0; i < 5; ++i) d.process(frame(0x110, 1000));
    EXPECT_EQ(d.alert_count(), 5u);
}

TEST(Detector, OutOfOrderAlertTimestampIsSuppressedNotUnderflowed) {
    Detector d;
    d.add_rule(std::make_unique<ScriptedRule>(0x110, "r"));
    d.process(frame(0x110, 2'000'000));
    d.process(frame(0x110, 1'000'000));  // older than the last alert
    EXPECT_EQ(d.alert_count(), 1u);
    EXPECT_EQ(d.alerts_suppressed(), 1u);
}

TEST(Detector, MaxAlertsCapDropsAndCounts) {
    DetectorConfig cfg;
    cfg.max_alerts = 3;
    cfg.cooldown_us = 0;
    Detector d(cfg);
    d.add_rule(std::make_unique<ScriptedRule>(0x110, "r"));
    for (int i = 0; i < 10; ++i) d.process(frame(0x110, static_cast<TimestampUs>(i)));
    EXPECT_EQ(d.alert_count(), 3u);
    EXPECT_EQ(d.alerts_dropped(), 7u);
}

TEST(Detector, AThrowingRuleDoesNotBlindTheOthers) {
    Detector d;
    d.add_rule(std::make_unique<ThrowingRule>());
    d.add_rule(std::make_unique<ScriptedRule>(0x110, "survivor"));
    EXPECT_NO_THROW(d.process(frame(0x110, 1)));
    EXPECT_EQ(d.rule_errors(), 1u);
    EXPECT_EQ(d.alert_count(), 1u);
}

TEST(Detector, ResetClearsAlertsCountersAndRuleHistory) {
    DetectorConfig cfg;
    cfg.cooldown_us = 1'000'000;
    Detector d(cfg);
    auto rule = std::make_unique<ScriptedRule>(0x110, "r");
    ScriptedRule* p = rule.get();
    d.add_rule(std::move(rule));
    d.process(frame(0x110, 10));
    d.process(frame(0x110, 20));  // suppressed
    d.reset();

    EXPECT_EQ(d.alert_count(), 0u);
    EXPECT_EQ(d.messages_seen(), 0u);
    EXPECT_EQ(d.alerts_suppressed(), 0u);
    EXPECT_EQ(p->resets, 1);
    d.process(frame(0x110, 30));  // cooldown memory was cleared too
    EXPECT_EQ(d.alert_count(), 1u);
}

TEST(Detector, ConcurrentPublishersAreSerialisedSafely) {
    Bus bus;
    Detector d(bus);
    auto rule = std::make_unique<ScriptedRule>(0x999, "never");  // counts frames without a lock of its own
    ScriptedRule* p = rule.get();
    d.add_rule(std::move(rule));

    constexpr int kThreads = 4;
    constexpr int kPerThread = 500;
    std::vector<std::thread> threads;
    for (int t = 0; t < kThreads; ++t) {
        threads.emplace_back([&bus] {
            for (int i = 0; i < kPerThread; ++i) bus.publish(frame(0x110));
        });
    }
    for (auto& th : threads) th.join();

    EXPECT_EQ(d.messages_seen(), static_cast<std::uint64_t>(kThreads * kPerThread));
    EXPECT_EQ(p->seen, kThreads * kPerThread);  // a data race here would show under TSan
}
