#pragma once

#include <cstdint>
#include <string>
#include <utility>

#include <securecan/attack/AttackerNode.hpp>

namespace securecan {

struct FloodConfig {
    std::string name = "flood";
    TimestampUs start_us = 0;
    TimestampUs end_us = 0;
    std::uint32_t id = 0x000;          ///< lowest ID = highest priority: wins every arbitration
    unsigned frames_per_step = 100;    ///< offered per simulation step (100 x 10 ms = 10 000 frames/s)
};

/// Denial of service: saturate the bus with top-priority frames so genuine
/// frames starve. It only hurts when a bus-load model is in use (see
/// sim/BusLoadModel.hpp); the in-process Bus alone has unlimited capacity.
/// Authentication does not help here: the flood frames are rejected, but they
/// have already used up the bus time.
class Flood final : public Attack {
public:
    explicit Flood(FloodConfig config) : config_(std::move(config)) {}

    [[nodiscard]] const char* name() const noexcept override { return config_.name.c_str(); }
    [[nodiscard]] TimestampUs start_us() const noexcept override { return config_.start_us; }
    [[nodiscard]] TimestampUs end_us() const noexcept override { return config_.end_us; }
    void tick(TimestampUs now_us, AttackerNode& attacker) override;

    [[nodiscard]] std::uint64_t frames_sent() const noexcept { return sent_; }

private:
    FloodConfig config_;
    std::uint64_t sent_ = 0;
};

}  // namespace securecan
