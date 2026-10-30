#include <securecan/attack/Flood.hpp>

namespace securecan {

void Flood::tick(TimestampUs now_us, AttackerNode& attacker) {
    if (now_us < config_.start_us || now_us >= config_.end_us) return;
    for (unsigned i = 0; i < config_.frames_per_step; ++i) {
        Message m;
        m.id = config_.id;
        m.dlc = 8;  // all zero payload: content is irrelevant, bus time is the weapon
        attacker.send(m);
        ++sent_;
    }
}

}  // namespace securecan
