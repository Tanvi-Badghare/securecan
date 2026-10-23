#pragma once

#include <atomic>
#include <chrono>
#include <cstdint>
#include <functional>
#include <memory>
#include <mutex>
#include <string>
#include <thread>

#include <securecan/bus/Bus.hpp>
#include <securecan/bus/Message.hpp>

namespace securecan {

class Authenticator;  // security/Authenticator.hpp

/// Base class for a simulated Electronic Control Unit that transmits
/// periodically.
///
/// Two ways to run it:
///  * Live:          `start()` spawns a thread that calls `on_tick()` every
///                   `period` using a fixed schedule (no cumulative drift).
///  * Deterministic: `tick_once(now_us)` runs exactly one tick on the calling
///                   thread, with no sleeping. Used by tests and the
///                   reproducible evaluation runs.
///
/// Do not mix the two on the same instance at the same time.
///
/// IMPORTANT for subclasses: call `stop()` in your own destructor. By the time
/// ~ECU() runs, the derived part no longer exists, so a still-running thread
/// would call a pure virtual function. ~ECU() calls stop() only as a safety net.
class ECU {
public:
    /// Throws std::invalid_argument if `period` is not positive.
    ECU(std::string name, Bus& bus, NodeId node_id, std::chrono::microseconds period);
    virtual ~ECU();

    ECU(const ECU&) = delete;
    ECU& operator=(const ECU&) = delete;

    /// Idempotent. Can be called again after stop().
    void start();
    /// Idempotent. Blocks until the thread has exited.
    void stop();
    /// Runs one tick synchronously (deterministic mode).
    void tick_once(TimestampUs now_us);

    /// Makes this ECU sign every frame it sends (CAN-FD-style trailer, see
    /// Message.hpp). The Authenticator should hold only this ECU's own keys.
    /// Call before start(); not safe to change while running.
    void set_signer(std::shared_ptr<Authenticator> signer);

    /// Redirects frames to `tx` instead of straight onto the bus, e.g. into the
    /// bus-load model. Call before start(); not safe to change while running.
    void set_transmitter(std::function<void(Message)> tx);

    /// Frames dropped because signing failed (no key for the ID, or the counter
    /// space is exhausted). A silent ECU is a finding, not an invisible failure.
    [[nodiscard]] std::uint64_t tx_failures() const noexcept { return tx_failures_.load(); }

    [[nodiscard]] bool running() const noexcept { return running_.load(); }
    [[nodiscard]] const std::string& name() const noexcept { return name_; }
    [[nodiscard]] NodeId node_id() const noexcept { return node_id_; }
    [[nodiscard]] std::chrono::microseconds period() const noexcept { return period_; }

    /// Completed ticks (live and deterministic).
    [[nodiscard]] std::uint64_t ticks() const noexcept { return ticks_.load(); }
    /// Ticks that threw. The exception is swallowed so one faulty ECU cannot
    /// terminate the process; check this in tests and demos.
    [[nodiscard]] std::uint64_t tick_errors() const noexcept { return tick_errors_.load(); }
    /// Live mode only: times a tick finished after the next deadline had already passed.
    [[nodiscard]] std::uint64_t overruns() const noexcept { return overruns_.load(); }

protected:
    /// Produce and publish this ECU's frames for time `now_us`.
    virtual void on_tick(TimestampUs now_us) = 0;

    /// Sign (if a signer is set) and transmit. Subclasses call this, never bus_.publish().
    void send(Message m);

    Bus& bus_;

private:
    void run();

    std::string name_;
    NodeId node_id_;
    std::chrono::microseconds period_;

    std::mutex lifecycle_mutex_;  // serialises start()/stop()
    std::thread thread_;
    std::atomic<bool> running_{false};
    std::atomic<std::uint64_t> ticks_{0};
    std::atomic<std::uint64_t> tick_errors_{0};
    std::atomic<std::uint64_t> overruns_{0};
    std::atomic<std::uint64_t> tx_failures_{0};
    std::shared_ptr<Authenticator> signer_;
    std::function<void(Message)> transmitter_;
};

}  // namespace securecan
