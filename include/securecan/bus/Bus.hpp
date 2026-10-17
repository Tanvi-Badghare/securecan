#pragma once

#include <atomic>
#include <cstdint>
#include <functional>
#include <memory>
#include <mutex>
#include <vector>

#include <securecan/bus/Message.hpp>

namespace securecan {

/// In-process model of a broadcast CAN bus.
///
/// Semantics (what is modelled):
///  * Broadcast: every subscriber receives every accepted frame.
///  * The bus, not the sender, stamps `timestamp_us` (arrival time).
///  * Frames that could not exist on a classic CAN wire (id > 0x7FF or
///    dlc > 8) are refused and counted.
///
/// NOT modelled: bit-level arbitration, error frames, bus-off, bit timing.
/// Delivery is synchronous, on the publisher's thread.
///
/// Thread safety: all member functions may be called from any thread.
/// Handlers run WITHOUT the bus lock held, so a handler may publish,
/// subscribe or unsubscribe without deadlocking.
///
/// Lifetime rule: after `unsubscribe()` returns, no NEW delivery to that
/// handler starts, but one already running on another thread may still
/// finish. Stop all publishers before destroying anything a handler uses.
///
/// A throwing handler never affects other subscribers or the publisher; the
/// exception is swallowed and counted in `handler_error_count()`.
class Bus {
public:
    using Handler = std::function<void(const Message&)>;
    using SubscriptionId = std::uint64_t;
    using TimeSource = std::function<TimestampUs()>;

    /// Default: monotonic wall time since construction. Inject a manual clock
    /// for deterministic tests and evaluation runs.
    explicit Bus(TimeSource time_source = steady_time_source());

    Bus(const Bus&) = delete;
    Bus& operator=(const Bus&) = delete;

    /// Registers a handler. Throws std::invalid_argument if it is empty.
    SubscriptionId subscribe(Handler handler);

    /// Returns true if the subscription existed.
    bool unsubscribe(SubscriptionId id);

    /// Stamps and broadcasts. Returns false (and delivers nothing) if the
    /// frame is not representable on classic CAN.
    bool publish(Message msg);

    [[nodiscard]] TimestampUs now_us() const;

    [[nodiscard]] std::uint64_t published_count() const noexcept { return published_.load(); }
    [[nodiscard]] std::uint64_t rejected_count() const noexcept { return rejected_.load(); }
    [[nodiscard]] std::uint64_t handler_error_count() const noexcept { return handler_errors_.load(); }
    [[nodiscard]] std::size_t subscriber_count() const;

    /// Monotonic clock starting at 0 when this function is called.
    [[nodiscard]] static TimeSource steady_time_source();

private:
    struct Subscription {
        SubscriptionId id;
        Handler handler;
        std::atomic<bool> active{true};
    };

    TimeSource time_source_;
    mutable std::mutex mutex_;
    std::vector<std::shared_ptr<Subscription>> subscriptions_;
    SubscriptionId next_id_ = 1;
    std::atomic<std::uint64_t> published_{0};
    std::atomic<std::uint64_t> rejected_{0};
    std::atomic<std::uint64_t> handler_errors_{0};
};

}  // namespace securecan
