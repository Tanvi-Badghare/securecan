#pragma once

#include <array>
#include <cstdint>
#include <map>
#include <memory>
#include <mutex>
#include <optional>

#include <securecan/bus/Message.hpp>
#include <securecan/security/KeyProvider.hpp>
#include <securecan/security/ReplayGuard.hpp>
#include <securecan/security/SecureFrame.hpp>

namespace securecan {

/// Outcome of verifying one frame. Only Accepted frames may be acted upon.
enum class Verdict : std::uint8_t {
    Accepted = 0,   ///< MAC valid and counter fresh
    Unsigned,       ///< no security trailer at all
    NoKey,          ///< this verifier has no key for the frame's ID
    Malformed,      ///< id or dlc cannot exist on the bus
    BadMac,         ///< MAC does not match: forged, corrupted, or wrong key
    Replay,         ///< MAC valid but counter is old or duplicated
    CounterJump     ///< MAC valid but counter jumped further than allowed
};
inline constexpr std::size_t kVerdictCount = 7;

[[nodiscard]] constexpr const char* to_string(Verdict v) noexcept {
    switch (v) {
        case Verdict::Accepted: return "accepted";
        case Verdict::Unsigned: return "unsigned";
        case Verdict::NoKey: return "no_key";
        case Verdict::Malformed: return "malformed";
        case Verdict::BadMac: return "bad_mac";
        case Verdict::Replay: return "replay";
        case Verdict::CounterJump: return "counter_jump";
    }
    return "unknown";
}

/// Signs outgoing frames and verifies incoming ones: truncated HMAC-SHA256 over
/// the bytes defined in SecureFrame::mac_input(), plus a per-ID freshness counter.
///
/// One instance plays one role. A SENDER's instance holds only that ECU's own
/// keys (RestrictedKeyProvider) and uses sign(). A RECEIVER's instance holds the
/// keys of the IDs it consumes and uses verify(); it also owns the ReplayGuard,
/// so every receiver tracks freshness independently.
///
/// Verification order matters and is fixed: key lookup, then MAC (constant-time),
/// and only a frame whose MAC is valid may touch the counter state. Otherwise an
/// attacker without the key could advance the counter and lock the sender out.
///
/// Thread-safe.
class Authenticator {
public:
    explicit Authenticator(std::shared_ptr<const KeyProvider> keys,
                           ReplayGuard guard = ReplayGuard{});

    /// Signs with the next counter for this ID (1, 2, 3, ...). Empty if the frame is
    /// invalid, this instance holds no key for the ID, or the 32-bit counter space
    /// is exhausted (it never wraps: the key must be rotated first).
    [[nodiscard]] std::optional<SecureFrame> sign(const Message& m);

    /// Signs with an explicit counter and leaves the counter state alone. Real ECUs
    /// use sign(). This exists for the attack simulation (a thief with a key can pick
    /// any counter) and for tests.
    [[nodiscard]] std::optional<SecureFrame> sign_at(const Message& m, std::uint32_t counter) const;

    [[nodiscard]] Verdict verify(const SecureFrame& f);
    /// Unsigned if the message has no trailer.
    [[nodiscard]] Verdict verify(const Message& m);

    /// Restores a transmit counter (real ECUs persist it across power cycles).
    void set_tx_counter(std::uint32_t can_id, std::uint32_t value);
    [[nodiscard]] std::optional<std::uint32_t> last_tx_counter(std::uint32_t can_id) const;

    [[nodiscard]] std::uint64_t count(Verdict v) const;
    [[nodiscard]] std::uint64_t frames_signed() const;
    [[nodiscard]] std::uint64_t counter_exhausted() const;

    /// Forgets every receive-side counter (e.g. a new session).
    void reset_receive_state() { guard_.reset(); }
    [[nodiscard]] const ReplayGuard& guard() const noexcept { return guard_; }

private:
    [[nodiscard]] std::array<std::uint8_t, kMacBytes> compute_mac(const Key& key, const Message& frame,
                                                                  std::uint32_t counter) const;
    Verdict record(Verdict v);

    std::shared_ptr<const KeyProvider> keys_;
    ReplayGuard guard_;

    mutable std::mutex mutex_;
    std::map<std::uint32_t, std::uint32_t> tx_counter_;
    std::array<std::uint64_t, kVerdictCount> verdicts_{};
    std::uint64_t signed_ = 0;
    std::uint64_t exhausted_ = 0;
};

}  // namespace securecan
