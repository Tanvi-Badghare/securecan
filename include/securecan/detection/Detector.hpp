#pragma once

#include <cstdint>
#include <map>
#include <memory>
#include <mutex>
#include <string>
#include <utility>
#include <vector>

#include <securecan/bus/Bus.hpp>
#include <securecan/detection/Alert.hpp>
#include <securecan/detection/Rule.hpp>

namespace securecan {

struct DetectorConfig {
    /// Alerts kept in memory; beyond this they are dropped and counted.
    std::size_t max_alerts = 100'000;
    /// After an alert for (rule, id), further alerts for the same pair within
    /// this window are suppressed and counted. Stops an injection attack from
    /// turning into thousands of identical alerts; the FIRST alert (what
    /// detection latency is measured from) is never suppressed. 0 disables.
    TimestampUs cooldown_us = 100'000;
};

/// Runs a set of rules over a stream of frames and collects their alerts.
///
/// Two ways to use it:
///  * Attached:   Detector(bus) listens to every frame on the bus.
///  * Standalone: Detector() + process(frame), e.g. when replaying a log.
///
/// Thread safety: all members are safe to call concurrently (live mode has
/// one publisher thread per ECU); rules run one frame at a time under a mutex.
///
/// Lifetime: construct it BEFORE the ECUs so it is destroyed AFTER them
/// (see the lifetime rule in Bus.hpp).
class Detector {
public:
    explicit Detector(DetectorConfig config = DetectorConfig{});
    explicit Detector(Bus& bus, DetectorConfig config = DetectorConfig{});
    ~Detector();

    Detector(const Detector&) = delete;
    Detector& operator=(const Detector&) = delete;

    /// Throws std::invalid_argument for a null rule.
    void add_rule(std::unique_ptr<Rule> rule);

    /// Feeds one frame to every rule.
    void process(const Message& msg);

    /// Clears alerts, counters and every rule's history.
    void reset();

    [[nodiscard]] std::vector<Alert> alerts() const;
    [[nodiscard]] std::size_t alert_count() const;
    [[nodiscard]] std::uint64_t messages_seen() const;
    [[nodiscard]] std::uint64_t alerts_suppressed() const;  ///< by cooldown
    [[nodiscard]] std::uint64_t alerts_dropped() const;     ///< by max_alerts
    [[nodiscard]] std::uint64_t rule_errors() const;        ///< rules that threw

private:
    void accept(const Alert& alert);  // caller holds mutex_

    DetectorConfig config_;
    Bus* bus_ = nullptr;
    Bus::SubscriptionId subscription_ = 0;

    mutable std::mutex mutex_;
    std::vector<std::unique_ptr<Rule>> rules_;
    std::vector<Alert> alerts_;
    std::vector<Alert> scratch_;
    std::map<std::pair<std::string, std::uint32_t>, TimestampUs> last_alert_us_;
    std::uint64_t messages_seen_ = 0;
    std::uint64_t suppressed_ = 0;
    std::uint64_t dropped_ = 0;
    std::uint64_t rule_errors_ = 0;
};

}  // namespace securecan
