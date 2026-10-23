#pragma once

#include <cstdint>
#include <map>
#include <mutex>
#include <optional>

namespace securecan {

enum class Freshness : std::uint8_t {
    Fresh,         ///< counter is ahead of the last accepted one, within the allowed jump
    Replayed,      ///< counter <= the last accepted one: old or duplicated
    TooFarAhead    ///< jumps further ahead than allowed: lost-frame tolerance exceeded
};

[[nodiscard]] constexpr const char* to_string(Freshness f) noexcept {
    switch (f) {
        case Freshness::Fresh: return "fresh";
        case Freshness::Replayed: return "replayed";
        case Freshness::TooFarAhead: return "too_far_ahead";
    }
    return "unknown";
}

/// Receiver-side freshness check, one counter stream per CAN ID.
///
/// Rule: a counter is Fresh iff  last < counter <= last + max_forward_jump,
/// where `last` starts at 0 for every ID (sender and receiver share a session
/// that begins at counter 0, so the first legal counter is 1).
///
///  * "Strictly greater" is what defeats replay: a recorded frame carries a
///    counter the receiver has already passed.
///  * The jump bound tolerates genuinely lost frames but stops a signer from
///    burning counter space. Without it, one frame with counter 0xFFFFFFF0 (from
///    a compromised key-holder) would make every legitimate frame look old.
///  * The first frame of a session must also be within the bound, so replaying
///    a frame recorded long into an earlier session does not slip in as "first".
///
/// IMPORTANT: check() only looks; commit() records. Call commit() only AFTER the
/// MAC has verified, or an attacker with no key could move the counter forward and
/// lock the real sender out. check_and_commit() does both in one locked step.
///
/// Thread-safe.
class ReplayGuard {
public:
    explicit ReplayGuard(std::uint32_t max_forward_jump = 1000) : max_jump_(max_forward_jump) {}

    [[nodiscard]] Freshness check(std::uint32_t can_id, std::uint32_t counter) const;
    void commit(std::uint32_t can_id, std::uint32_t counter);
    /// Commits only if the result is Fresh.
    Freshness check_and_commit(std::uint32_t can_id, std::uint32_t counter);

    [[nodiscard]] std::optional<std::uint32_t> last(std::uint32_t can_id) const;
    [[nodiscard]] std::uint32_t max_forward_jump() const noexcept { return max_jump_; }
    void reset();

    ReplayGuard(ReplayGuard&& other) noexcept;
    ReplayGuard& operator=(ReplayGuard&& other) noexcept;
    ReplayGuard(const ReplayGuard&) = delete;
    ReplayGuard& operator=(const ReplayGuard&) = delete;

private:
    [[nodiscard]] Freshness check_locked(std::uint32_t can_id, std::uint32_t counter) const;

    std::uint32_t max_jump_;
    mutable std::mutex mutex_;
    std::map<std::uint32_t, std::uint32_t> last_;
};

}  // namespace securecan
