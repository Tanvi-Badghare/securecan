#pragma once

#include <atomic>
#include <cstdint>
#include <functional>
#include <memory>
#include <utility>

#include <securecan/bus/Bus.hpp>
#include <securecan/security/Authenticator.hpp>

namespace securecan {

/// What the receiver decided about one frame. `true_sender` is GROUND TRUTH for
/// the evaluation harness only: the receiver's verdict never depends on it
/// (a test enforces this), because a real receiver cannot see who sent a frame.
struct Decision {
    TimestampUs t_us = 0;
    std::uint32_t id = 0;
    Verdict verdict = Verdict::Accepted;
    NodeId true_sender = 0;
};

struct ReceiverConfig {
    /// true:  frames without a valid trailer are rejected (enforcing mode).
    /// false: frames with NO trailer pass through (migration / mixed fleet);
    ///        frames that carry a trailer are still fully verified.
    bool require_auth = true;
};

/// A consumer's front door: listens to every frame on the bus, verifies it, and
/// forwards only accepted frames to a sink. Everything downstream of the sink
/// (dashboard logic, a gateway, a detector) sees verified data only.
///
/// Lifetime: construct before the ECUs, destroy after them (see Bus.hpp).
class SecureReceiver {
public:
    using Sink = std::function<void(const Message&)>;
    using Observer = std::function<void(const Decision&)>;

    SecureReceiver(Bus& bus, std::shared_ptr<Authenticator> verifier,
                   ReceiverConfig config = ReceiverConfig{});
    ~SecureReceiver();

    SecureReceiver(const SecureReceiver&) = delete;
    SecureReceiver& operator=(const SecureReceiver&) = delete;

    /// Set both before traffic starts; not safe to change while frames flow.
    void set_accepted_sink(Sink sink) { sink_ = std::move(sink); }
    void set_decision_observer(Observer observer) { observer_ = std::move(observer); }

    [[nodiscard]] std::uint64_t accepted() const noexcept { return accepted_.load(); }
    [[nodiscard]] std::uint64_t rejected() const noexcept { return rejected_.load(); }
    [[nodiscard]] std::uint64_t passed_unsigned() const noexcept { return passed_unsigned_.load(); }
    [[nodiscard]] const Authenticator& verifier() const noexcept { return *verifier_; }

private:
    void on_message(const Message& m);

    Bus& bus_;
    std::shared_ptr<Authenticator> verifier_;
    ReceiverConfig config_;
    Sink sink_;
    Observer observer_;
    Bus::SubscriptionId subscription_ = 0;
    std::atomic<std::uint64_t> accepted_{0};
    std::atomic<std::uint64_t> rejected_{0};
    std::atomic<std::uint64_t> passed_unsigned_{0};
};

}  // namespace securecan
