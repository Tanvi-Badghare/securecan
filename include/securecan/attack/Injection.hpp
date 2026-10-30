#pragma once

#include <cstdint>
#include <functional>
#include <memory>
#include <random>
#include <string>

#include <securecan/attack/AttackerNode.hpp>
#include <securecan/security/Authenticator.hpp>

namespace securecan {

/// How an injected frame pretends to be authentic.
enum class AuthMode : std::uint8_t {
    None,      ///< plain frame, no trailer (an attacker that does not know authentication exists)
    BogusMac,  ///< trailer with a plausible counter and a random MAC (a blind forgery)
    Signed     ///< properly signed with a key the attacker holds (stolen), counter = next one it saw
};

struct InjectionConfig {
    std::string name = "injection";
    TimestampUs start_us = 0;
    TimestampUs end_us = 0;
    TimestampUs period_us = 10'000;
    /// Builds the forged frame for the current time (id, dlc, data).
    std::function<Message(TimestampUs)> make_frame;
    AuthMode auth = AuthMode::None;
    /// For AuthMode::Signed: the attacker's own signing capability. It holds only
    /// the keys the scenario says were stolen; it cannot sign what it has no key for.
    std::shared_ptr<Authenticator> signer;
    std::uint64_t seed = 1;  ///< for BogusMac's random tags: fixed seed, reproducible runs
    /// How far ahead of the newest counter it has seen the attacker aims. The
    /// genuine ECU's frame for the current period is usually already in flight with
    /// "newest + 1", so a forgery with the same number loses the race and is judged
    /// a replay. A lead of 2 lets it land fresh, and then the genuine ECU's next frame
    /// is the one that looks old: a forger that wins the counter race locks the real
    /// sender out. (The jump bound in ReplayGuard limits how far ahead it can go.)
    std::uint32_t counter_lead = 2;
};

/// Injection and spoofing: sends forged frames of a chosen ID during a window.
/// At most one frame per simulation step.
class Injection final : public Attack {
public:
    explicit Injection(InjectionConfig config);

    [[nodiscard]] const char* name() const noexcept override { return config_.name.c_str(); }
    [[nodiscard]] TimestampUs start_us() const noexcept override { return config_.start_us; }
    [[nodiscard]] TimestampUs end_us() const noexcept override { return config_.end_us; }
    void tick(TimestampUs now_us, AttackerNode& attacker) override;

    [[nodiscard]] std::uint64_t frames_sent() const noexcept { return sent_; }
    /// Frames the attacker could not forge because it lacked the key.
    [[nodiscard]] std::uint64_t sign_denied() const noexcept { return sign_denied_; }

private:
    InjectionConfig config_;
    std::mt19937_64 rng_;
    TimestampUs next_due_us_ = 0;
    bool started_ = false;
    std::uint64_t sent_ = 0;
    std::uint64_t sign_denied_ = 0;
};

}  // namespace securecan
