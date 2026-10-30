#include <securecan/attack/Injection.hpp>

#include <stdexcept>
#include <utility>

namespace securecan {

Injection::Injection(InjectionConfig config) : config_(std::move(config)), rng_(config_.seed) {
    if (!config_.make_frame) throw std::invalid_argument("Injection: make_frame is required");
    if (config_.period_us == 0) throw std::invalid_argument("Injection: period must be > 0");
    if (config_.auth == AuthMode::Signed && !config_.signer) {
        throw std::invalid_argument("Injection: AuthMode::Signed needs a signer");
    }
}

void Injection::tick(TimestampUs now_us, AttackerNode& attacker) {
    if (now_us < config_.start_us || now_us >= config_.end_us) return;
    if (!started_) {
        started_ = true;
        next_due_us_ = config_.start_us;
    }
    if (now_us < next_due_us_) return;
    next_due_us_ += config_.period_us;
    if (next_due_us_ <= now_us) next_due_us_ = now_us + config_.period_us;  // do not burst after a gap

    Message m = config_.make_frame(now_us);
    // Aim ahead of the newest counter the attacker has sniffed (see counter_lead).
    const std::uint32_t next_counter =
        attacker.last_seen_counter(m.id).value_or(0U) + config_.counter_lead;

    switch (config_.auth) {
        case AuthMode::None:
            break;
        case AuthMode::BogusMac: {
            AuthTag tag;
            tag.counter = next_counter;
            const std::uint64_t r = rng_();
            for (std::size_t i = 0; i < kMacBytes; ++i) {
                tag.mac[i] = static_cast<std::uint8_t>(r >> (8U * i));
            }
            m.auth = tag;
            break;
        }
        case AuthMode::Signed: {
            const auto f = config_.signer->sign_at(m, next_counter);
            if (!f) {
                ++sign_denied_;
                return;  // no key for this ID: the attacker cannot produce the frame
            }
            m = f->to_message();
            break;
        }
    }
    attacker.send(std::move(m));
    ++sent_;
}

}  // namespace securecan
