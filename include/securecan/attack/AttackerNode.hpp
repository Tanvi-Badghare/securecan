#pragma once

#include <cstdint>
#include <functional>
#include <map>
#include <mutex>
#include <optional>
#include <vector>

#include <securecan/bus/Bus.hpp>
#include <securecan/bus/MessageId.hpp>

namespace securecan {

/// The attacker's presence on the bus.
///
/// Capabilities (the threat model, docs/threat_model.md): it can transmit any
/// valid frame at any time and it can read every frame on the bus. It cannot
/// remove or alter another node's frame, and it holds no keys unless a scenario
/// explicitly gives it a stolen one.
///
/// It marks its own frames with `sender = node::ATTACKER`. That is GROUND TRUTH
/// for the evaluation; receivers and detectors never read it.
///
/// Not an ECU: no ECU header includes this file.
class AttackerNode {
public:
    using Transmit = std::function<void(Message)>;

    explicit AttackerNode(Bus& bus, NodeId id = node::ATTACKER);
    ~AttackerNode();

    AttackerNode(const AttackerNode&) = delete;
    AttackerNode& operator=(const AttackerNode&) = delete;

    /// Route frames somewhere other than straight onto the bus (the bus-load model).
    void set_transmitter(Transmit tx) { transmitter_ = std::move(tx); }

    /// Stamps `sender` and transmits.
    void send(Message m);

    /// Starts recording every frame sent by anyone else, including trailers
    /// verbatim: what a real attacker with a bus tap would capture.
    /// Keeps at most `max_frames`; later frames are ignored.
    void start_sniffing(std::size_t max_frames = 200'000);

    [[nodiscard]] std::vector<Message> captured() const;

    /// Newest counter seen in a trailer on this ID (a sniffing attacker learns
    /// where the counter is, and a thief with a key can sign "the next one").
    [[nodiscard]] std::optional<std::uint32_t> last_seen_counter(std::uint32_t can_id) const;

    [[nodiscard]] NodeId id() const noexcept { return id_; }
    [[nodiscard]] std::uint64_t frames_sent() const noexcept { return sent_; }

private:
    Bus& bus_;
    NodeId id_;
    Transmit transmitter_;
    Bus::SubscriptionId sniff_subscription_ = 0;
    std::size_t max_captured_ = 0;

    mutable std::mutex mutex_;
    std::vector<Message> captured_;
    std::map<std::uint32_t, std::uint32_t> last_counter_;
    std::uint64_t sent_ = 0;
};

/// A scripted misbehaviour. The scenario loop calls tick() once per simulation
/// step (after the ECUs have ticked), so runs are deterministic.
class Attack {
public:
    virtual ~Attack() = default;

    [[nodiscard]] virtual const char* name() const noexcept = 0;
    /// First moment this attack may put anything on the bus (ground truth for latency).
    [[nodiscard]] virtual TimestampUs start_us() const noexcept = 0;
    /// End of its active window.
    [[nodiscard]] virtual TimestampUs end_us() const noexcept = 0;

    virtual void tick(TimestampUs now_us, AttackerNode& attacker) = 0;
};

}  // namespace securecan
