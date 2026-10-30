#include <securecan/attack/Replay.hpp>

#include <stdexcept>

namespace securecan {

ReplayAttack::ReplayAttack(ReplayAttackConfig config) : config_(std::move(config)) {
    if (config_.record_end_us <= config_.record_start_us) {
        throw std::invalid_argument("ReplayAttack: record window must have positive length");
    }
    if (config_.replay_start_us < config_.record_end_us) {
        throw std::invalid_argument("ReplayAttack: replay must start after the recording ends");
    }
}

void ReplayAttack::tick(TimestampUs now_us, AttackerNode& attacker) {
    if (now_us < config_.replay_start_us) return;

    if (!prepared_) {
        prepared_ = true;
        for (const Message& m : attacker.captured()) {
            if (m.id == config_.id && m.timestamp_us >= config_.record_start_us &&
                m.timestamp_us < config_.record_end_us) {
                recording_.push_back(m);
            }
        }
    }

    const TimestampUs elapsed = now_us - config_.replay_start_us;
    while (next_ < recording_.size() &&
           recording_[next_].timestamp_us - config_.record_start_us <= elapsed) {
        attacker.send(recording_[next_]);  // verbatim, including any trailer
        ++sent_;
        ++next_;
    }
}

}  // namespace securecan
