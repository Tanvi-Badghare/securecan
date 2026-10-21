#include <securecan/detection/Detector.hpp>

#include <stdexcept>

namespace securecan {

Detector::Detector(DetectorConfig config) : config_(config) {}

Detector::Detector(Bus& bus, DetectorConfig config) : config_(config), bus_(&bus) {
    subscription_ = bus.subscribe([this](const Message& m) { process(m); });
}

Detector::~Detector() {
    if (bus_ != nullptr) bus_->unsubscribe(subscription_);
}

void Detector::add_rule(std::unique_ptr<Rule> rule) {
    if (!rule) throw std::invalid_argument("Detector::add_rule: rule must not be null");
    std::lock_guard<std::mutex> lock(mutex_);
    rules_.push_back(std::move(rule));
}

void Detector::process(const Message& msg) {
    std::lock_guard<std::mutex> lock(mutex_);
    ++messages_seen_;
    scratch_.clear();
    for (auto& rule : rules_) {
        try {
            rule->on_message(msg, scratch_);
        } catch (...) {
            ++rule_errors_;  // a broken rule must not blind the others
        }
    }
    for (const Alert& a : scratch_) accept(a);
}

void Detector::accept(const Alert& alert) {
    const auto key = std::make_pair(alert.rule, alert.id);
    const auto it = last_alert_us_.find(key);
    if (config_.cooldown_us > 0 && it != last_alert_us_.end()) {
        // Out-of-order timestamps count as "elapsed 0": suppressed.
        const TimestampUs elapsed = alert.t_us >= it->second ? alert.t_us - it->second : 0;
        if (elapsed < config_.cooldown_us) {
            ++suppressed_;
            return;
        }
    }
    if (alerts_.size() >= config_.max_alerts) {
        ++dropped_;
        return;
    }
    alerts_.push_back(alert);
    last_alert_us_[key] = alert.t_us;
}

void Detector::reset() {
    std::lock_guard<std::mutex> lock(mutex_);
    alerts_.clear();
    scratch_.clear();
    last_alert_us_.clear();
    messages_seen_ = suppressed_ = dropped_ = rule_errors_ = 0;
    for (auto& rule : rules_) rule->reset();
}

std::vector<Alert> Detector::alerts() const {
    std::lock_guard<std::mutex> lock(mutex_);
    return alerts_;
}

std::size_t Detector::alert_count() const {
    std::lock_guard<std::mutex> lock(mutex_);
    return alerts_.size();
}

std::uint64_t Detector::messages_seen() const {
    std::lock_guard<std::mutex> lock(mutex_);
    return messages_seen_;
}

std::uint64_t Detector::alerts_suppressed() const {
    std::lock_guard<std::mutex> lock(mutex_);
    return suppressed_;
}

std::uint64_t Detector::alerts_dropped() const {
    std::lock_guard<std::mutex> lock(mutex_);
    return dropped_;
}

std::uint64_t Detector::rule_errors() const {
    std::lock_guard<std::mutex> lock(mutex_);
    return rule_errors_;
}

}  // namespace securecan
