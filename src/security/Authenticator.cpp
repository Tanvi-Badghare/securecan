#include <securecan/security/Authenticator.hpp>

#include <limits>
#include <stdexcept>
#include <utility>

#include <securecan/security/Hmac.hpp>

namespace securecan {

Authenticator::Authenticator(std::shared_ptr<const KeyProvider> keys, ReplayGuard guard)
    : keys_(std::move(keys)), guard_(std::move(guard)) {
    if (!keys_) throw std::invalid_argument("Authenticator: key provider must not be null");
}

std::array<std::uint8_t, kMacBytes> Authenticator::compute_mac(const Key& key, const Message& frame,
                                                               std::uint32_t counter) const {
    const std::vector<std::uint8_t> input = SecureFrame::mac_input(frame, counter);
    const Digest d = hmac_sha256(key.data(), key.size(), input.data(), input.size());
    std::array<std::uint8_t, kMacBytes> mac{};
    for (std::size_t i = 0; i < kMacBytes; ++i) mac[i] = d[i];  // truncate: keep the first bytes
    return mac;
}

std::optional<SecureFrame> Authenticator::sign_at(const Message& m, std::uint32_t counter) const {
    if (!m.is_valid()) return std::nullopt;
    const auto key = keys_->key_for(m.id);
    if (!key) return std::nullopt;

    SecureFrame f;
    f.frame = m;
    f.frame.auth.reset();
    f.tag.counter = counter;
    f.tag.mac = compute_mac(*key, f.frame, counter);
    return f;
}

std::optional<SecureFrame> Authenticator::sign(const Message& m) {
    if (!m.is_valid()) return std::nullopt;
    if (!keys_->key_for(m.id)) return std::nullopt;

    std::uint32_t counter = 0;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        std::uint32_t& c = tx_counter_[m.id];
        if (c == std::numeric_limits<std::uint32_t>::max()) {
            ++exhausted_;
            return std::nullopt;  // never wrap: a reused counter would be accepted as fresh
        }
        counter = ++c;
        ++signed_;
    }
    return sign_at(m, counter);
}

Verdict Authenticator::record(Verdict v) {
    std::lock_guard<std::mutex> lock(mutex_);
    ++verdicts_[static_cast<std::size_t>(v)];
    return v;
}

Verdict Authenticator::verify(const SecureFrame& f) {
    if (!f.frame.is_valid()) return record(Verdict::Malformed);

    const auto key = keys_->key_for(f.frame.id);
    if (!key) return record(Verdict::NoKey);

    const auto expected = compute_mac(*key, f.frame, f.tag.counter);
    if (!constant_time_equal(expected.data(), f.tag.mac.data(), kMacBytes)) {
        return record(Verdict::BadMac);  // counter state is NOT touched
    }

    switch (guard_.check_and_commit(f.frame.id, f.tag.counter)) {
        case Freshness::Fresh: return record(Verdict::Accepted);
        case Freshness::Replayed: return record(Verdict::Replay);
        case Freshness::TooFarAhead: return record(Verdict::CounterJump);
    }
    return record(Verdict::Malformed);  // unreachable
}

Verdict Authenticator::verify(const Message& m) {
    const auto f = SecureFrame::from_message(m);
    if (!f) return record(Verdict::Unsigned);
    return verify(*f);
}

void Authenticator::set_tx_counter(std::uint32_t can_id, std::uint32_t value) {
    std::lock_guard<std::mutex> lock(mutex_);
    tx_counter_[can_id] = value;
}

std::optional<std::uint32_t> Authenticator::last_tx_counter(std::uint32_t can_id) const {
    std::lock_guard<std::mutex> lock(mutex_);
    const auto it = tx_counter_.find(can_id);
    if (it == tx_counter_.end()) return std::nullopt;
    return it->second;
}

std::uint64_t Authenticator::count(Verdict v) const {
    std::lock_guard<std::mutex> lock(mutex_);
    return verdicts_[static_cast<std::size_t>(v)];
}

std::uint64_t Authenticator::frames_signed() const {
    std::lock_guard<std::mutex> lock(mutex_);
    return signed_;
}

std::uint64_t Authenticator::counter_exhausted() const {
    std::lock_guard<std::mutex> lock(mutex_);
    return exhausted_;
}

}  // namespace securecan
