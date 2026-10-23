#include <securecan/security/KeyProvider.hpp>

#include <algorithm>
#include <cstring>
#include <stdexcept>
#include <string>
#include <utility>

#include <securecan/security/Hmac.hpp>

namespace securecan {

namespace {
bool contains(const std::vector<std::uint32_t>& v, std::uint32_t x) {
    return std::find(v.begin(), v.end(), x) != v.end();
}
}  // namespace

Key derive_key(const Key& master, std::uint32_t can_id) {
    std::vector<std::uint8_t> msg;
    const std::string label = "securecan/key/v1";
    msg.assign(label.begin(), label.end());
    for (unsigned i = 0; i < 4; ++i) msg.push_back(static_cast<std::uint8_t>(can_id >> (8U * i)));
    return hmac_sha256(master.data(), master.size(), msg.data(), msg.size());
}

Key key_from_seed(std::uint64_t seed) {
    std::vector<std::uint8_t> msg;
    const std::string label = "securecan/demo-seed";
    msg.assign(label.begin(), label.end());
    for (unsigned i = 0; i < 8; ++i) msg.push_back(static_cast<std::uint8_t>(seed >> (8U * i)));
    return sha256(msg);
}

PerIdKeyProvider::PerIdKeyProvider(const Key& master, std::vector<std::uint32_t> ids) {
    for (const std::uint32_t id : ids) keys_[id] = derive_key(master, id);
}

std::optional<Key> PerIdKeyProvider::key_for(std::uint32_t can_id) const {
    const auto it = keys_.find(can_id);
    if (it == keys_.end()) return std::nullopt;
    return it->second;
}

SharedKeyProvider::SharedKeyProvider(const Key& key, std::vector<std::uint32_t> ids)
    : key_(key), ids_(std::move(ids)) {}

std::optional<Key> SharedKeyProvider::key_for(std::uint32_t can_id) const {
    if (!contains(ids_, can_id)) return std::nullopt;
    return key_;
}

RestrictedKeyProvider::RestrictedKeyProvider(std::shared_ptr<const KeyProvider> base,
                                             std::vector<std::uint32_t> allowed_ids)
    : base_(std::move(base)), allowed_(std::move(allowed_ids)) {
    if (!base_) throw std::invalid_argument("RestrictedKeyProvider: base must not be null");
}

std::optional<Key> RestrictedKeyProvider::key_for(std::uint32_t can_id) const {
    if (!contains(allowed_, can_id)) return std::nullopt;
    return base_->key_for(can_id);
}

}  // namespace securecan
