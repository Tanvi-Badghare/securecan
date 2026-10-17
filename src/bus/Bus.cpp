#include <securecan/bus/Bus.hpp>

#include <algorithm>
#include <chrono>
#include <stdexcept>
#include <utility>

namespace securecan {

Bus::TimeSource Bus::steady_time_source() {
    const auto epoch = std::chrono::steady_clock::now();
    return [epoch]() -> TimestampUs {
        const auto elapsed = std::chrono::steady_clock::now() - epoch;
        return static_cast<TimestampUs>(
            std::chrono::duration_cast<std::chrono::microseconds>(elapsed).count());
    };
}

Bus::Bus(TimeSource time_source) : time_source_(std::move(time_source)) {
    if (!time_source_) {
        throw std::invalid_argument("Bus: time source must not be empty");
    }
}

Bus::SubscriptionId Bus::subscribe(Handler handler) {
    if (!handler) {
        throw std::invalid_argument("Bus::subscribe: handler must not be empty");
    }
    auto sub = std::make_shared<Subscription>();
    sub->handler = std::move(handler);

    std::lock_guard<std::mutex> lock(mutex_);
    sub->id = next_id_++;
    subscriptions_.push_back(sub);
    return sub->id;
}

bool Bus::unsubscribe(SubscriptionId id) {
    std::lock_guard<std::mutex> lock(mutex_);
    const auto it = std::find_if(subscriptions_.begin(), subscriptions_.end(),
                                 [id](const auto& s) { return s->id == id; });
    if (it == subscriptions_.end()) return false;
    (*it)->active.store(false);  // stops deliveries from snapshots already taken
    subscriptions_.erase(it);
    return true;
}

bool Bus::publish(Message msg) {
    if (!msg.is_valid()) {
        ++rejected_;
        return false;
    }
    msg.timestamp_us = time_source_();

    // Snapshot under the lock, deliver outside it.
    std::vector<std::shared_ptr<Subscription>> snapshot;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        snapshot = subscriptions_;
    }
    for (const auto& sub : snapshot) {
        if (!sub->active.load()) continue;
        try {
            sub->handler(msg);
        } catch (...) {
            ++handler_errors_;
        }
    }
    ++published_;
    return true;
}

TimestampUs Bus::now_us() const { return time_source_(); }

std::size_t Bus::subscriber_count() const {
    std::lock_guard<std::mutex> lock(mutex_);
    return subscriptions_.size();
}

}  // namespace securecan
