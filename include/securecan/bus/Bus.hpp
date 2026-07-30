#pragma once

#include <functional>
#include <mutex>
#include <vector>

#include "Message.hpp"

namespace securecan {

// Stands in for the physical CAN wire: every ECU on the bus hears every
// message. No sockets, no networking — just a thread-safe broadcast so we
// can focus on the security concepts rather than transport plumbing.
class Bus {
public:
    using Subscriber = std::function<void(const Message&)>;

    // Called by an ECU (or the dashboard/detector later) to receive every
    // message published on the bus. Returns nothing — subscribers are
    // fire-and-forget for now.
    void subscribe(Subscriber subscriber) {
        std::lock_guard<std::mutex> lock(mutex_);
        subscribers_.push_back(std::move(subscriber));
    }

    // Called by an ECU to broadcast a message to every subscriber.
    void publish(const Message& message) {
        std::lock_guard<std::mutex> lock(mutex_);
        for (const auto& subscriber : subscribers_) {
            subscriber(message);
        }
    }

private:
    std::mutex mutex_;
    std::vector<Subscriber> subscribers_;
};

} // namespace securecan