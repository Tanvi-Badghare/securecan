#include <securecan/attack/AttackerNode.hpp>

#include <utility>

namespace securecan {

AttackerNode::AttackerNode(Bus& bus, NodeId id) : bus_(bus), id_(id) {}

AttackerNode::~AttackerNode() {
    if (sniff_subscription_ != 0) bus_.unsubscribe(sniff_subscription_);
}

void AttackerNode::send(Message m) {
    m.sender = id_;
    ++sent_;
    if (transmitter_) {
        transmitter_(std::move(m));
    } else {
        bus_.publish(std::move(m));
    }
}

void AttackerNode::start_sniffing(std::size_t max_frames) {
    if (sniff_subscription_ != 0) return;
    max_captured_ = max_frames;
    sniff_subscription_ = bus_.subscribe([this](const Message& m) {
        if (m.sender == id_) return;  // it knows what it sent itself
        std::lock_guard<std::mutex> lock(mutex_);
        if (m.auth) last_counter_[m.id] = m.auth->counter;
        if (captured_.size() < max_captured_) captured_.push_back(m);
    });
}

std::vector<Message> AttackerNode::captured() const {
    std::lock_guard<std::mutex> lock(mutex_);
    return captured_;
}

std::optional<std::uint32_t> AttackerNode::last_seen_counter(std::uint32_t can_id) const {
    std::lock_guard<std::mutex> lock(mutex_);
    const auto it = last_counter_.find(can_id);
    if (it == last_counter_.end()) return std::nullopt;
    return it->second;
}

}  // namespace securecan
