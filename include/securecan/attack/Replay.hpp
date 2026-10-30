#pragma once

#include <cstdint>
#include <string>
#include <utility>
#include <vector>

#include <securecan/attack/AttackerNode.hpp>

namespace securecan {

struct ReplayAttackConfig {
    std::string name = "replay";
    std::uint32_t id = can_id::ENGINE_STATUS;  ///< which signal to record and replay
    TimestampUs record_start_us = 0;
    TimestampUs record_end_us = 0;
    TimestampUs replay_start_us = 0;
};

/// Records genuine frames of one ID from the bus (the attacker must be sniffing
/// during the recording window), then re-transmits them VERBATIM, trailers
/// included, starting at `replay_start_us` and keeping the original spacing.
///
/// Every replayed frame is individually perfect: valid encoding, plausible values
/// and, when authentication is on, a valid MAC. What gives it away is only that
/// its counter is old (ReplayGuard) or that it contradicts the live traffic
/// (detection rules).
class ReplayAttack final : public Attack {
public:
    explicit ReplayAttack(ReplayAttackConfig config);

    [[nodiscard]] const char* name() const noexcept override { return config_.name.c_str(); }
    [[nodiscard]] TimestampUs start_us() const noexcept override { return config_.replay_start_us; }
    [[nodiscard]] TimestampUs end_us() const noexcept override {
        return config_.replay_start_us + (config_.record_end_us - config_.record_start_us);
    }
    void tick(TimestampUs now_us, AttackerNode& attacker) override;

    [[nodiscard]] std::uint64_t frames_sent() const noexcept { return sent_; }
    [[nodiscard]] std::size_t frames_recorded() const noexcept { return recording_.size(); }

private:
    ReplayAttackConfig config_;
    bool prepared_ = false;
    std::vector<Message> recording_;
    std::size_t next_ = 0;
    std::uint64_t sent_ = 0;
};

}  // namespace securecan
