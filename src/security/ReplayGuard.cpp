#include <securecan/security/ReplayGuard.hpp>

#include <utility>

namespace securecan {

ReplayGuard::ReplayGuard(ReplayGuard&& other) noexcept : max_jump_(other.max_jump_) {
    std::lock_guard<std::mutex> lock(other.mutex_);
    last_ = std::move(other.last_);
}

ReplayGuard& ReplayGuard::operator=(ReplayGuard&& other) noexcept {
    if (this != &other) {
        std::scoped_lock lock(mutex_, other.mutex_);
        max_jump_ = other.max_jump_;
        last_ = std::move(other.last_);
    }
    return *this;
}

Freshness ReplayGuard::check_locked(std::uint32_t can_id, std::uint32_t counter) const {
    const auto it = last_.find(can_id);
    const std::uint32_t last = it == last_.end() ? 0U : it->second;
    if (counter <= last) return Freshness::Replayed;
    // 64-bit arithmetic: last + max_jump could overflow 32 bits near the top.
    if (static_cast<std::uint64_t>(counter) > static_cast<std::uint64_t>(last) + max_jump_) {
        return Freshness::TooFarAhead;
    }
    return Freshness::Fresh;
}

Freshness ReplayGuard::check(std::uint32_t can_id, std::uint32_t counter) const {
    std::lock_guard<std::mutex> lock(mutex_);
    return check_locked(can_id, counter);
}

void ReplayGuard::commit(std::uint32_t can_id, std::uint32_t counter) {
    std::lock_guard<std::mutex> lock(mutex_);
    auto& slot = last_[can_id];
    if (counter > slot) slot = counter;  // never moves backwards
}

Freshness ReplayGuard::check_and_commit(std::uint32_t can_id, std::uint32_t counter) {
    std::lock_guard<std::mutex> lock(mutex_);
    const Freshness f = check_locked(can_id, counter);
    if (f == Freshness::Fresh) last_[can_id] = counter;
    return f;
}

std::optional<std::uint32_t> ReplayGuard::last(std::uint32_t can_id) const {
    std::lock_guard<std::mutex> lock(mutex_);
    const auto it = last_.find(can_id);
    if (it == last_.end()) return std::nullopt;
    return it->second;
}

void ReplayGuard::reset() {
    std::lock_guard<std::mutex> lock(mutex_);
    last_.clear();
}

}  // namespace securecan
