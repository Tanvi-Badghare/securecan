#pragma once

#include <atomic>
#include <chrono>
#include <string>
#include <thread>

#include "securecan/bus/Bus.hpp"
#include "securecan/bus/Message.hpp"

namespace securecan {

// Every simulated ECU (Engine, Brake, Steering, Telemetry...) inherits from
// this. Each ECU runs its own thread and calls tick() on a fixed period,
// just like a real ECU broadcasting at a fixed rate on the bus.
class ECU {
public:
    ECU(std::string name, uint32_t arbitration_id, Bus& bus,
        std::chrono::milliseconds period)
        : name_(std::move(name)),
          arbitration_id_(arbitration_id),
          bus_(bus),
          period_(period) {}

    virtual ~ECU() { stop(); }

    void start() {
        running_ = true;
        thread_ = std::thread([this] { run(); });
    }

    void stop() {
        if (running_.exchange(false) && thread_.joinable()) {
            thread_.join();
        }
    }

    const std::string& name() const { return name_; }

protected:
    // Subclasses build and return the next Message to publish. Called once
    // per period on this ECU's own thread.
    virtual Message tick() = 0;

    std::string name_;
    uint32_t arbitration_id_;
    Bus& bus_;

private:
    void run() {
        while (running_) {
            Message msg = tick();
            msg.sender = name_;
            msg.arbitration_id = arbitration_id_;
            msg.timestamp_ns = Message::nowNanos();
            msg.sequence = sequence_++;
            bus_.publish(msg);
            std::this_thread::sleep_for(period_);
        }
    }

    std::chrono::milliseconds period_;
    std::atomic<bool> running_{false};
    std::thread thread_;
    uint32_t sequence_{0};
};

} // namespace securecan