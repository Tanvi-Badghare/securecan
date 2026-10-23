#pragma once

#include <array>
#include <cstdint>
#include <map>
#include <memory>
#include <optional>
#include <vector>

namespace securecan {

using Key = std::array<std::uint8_t, 32>;

/// Per-ID key derivation: HMAC-SHA256(master, "securecan/key/v1" || id as 4 bytes LE).
/// Knowing the key for one ID reveals nothing about the key for another.
[[nodiscard]] Key derive_key(const Key& master, std::uint32_t can_id);

/// Deterministic key from a number: SHA-256("securecan/demo-seed" || seed).
/// FOR REPRODUCIBLE SIMULATION ONLY. A key anyone can recompute from a small
/// number is not a secret. Real keys come from a CSPRNG or an HSM, and
/// provisioning/rotation is out of scope (docs/limitations.md).
[[nodiscard]] Key key_from_seed(std::uint64_t seed);

/// Answers: "which key protects frames with this CAN ID?". An empty answer means
/// the holder may neither sign nor verify that ID.
class KeyProvider {
public:
    virtual ~KeyProvider() = default;
    [[nodiscard]] virtual std::optional<Key> key_for(std::uint32_t can_id) const = 0;
};

/// A different key per ID, all derived from one master secret.
/// Compromising one ECU's key does not let an attacker forge another ID.
class PerIdKeyProvider final : public KeyProvider {
public:
    PerIdKeyProvider(const Key& master, std::vector<std::uint32_t> ids);
    [[nodiscard]] std::optional<Key> key_for(std::uint32_t can_id) const override;

private:
    std::map<std::uint32_t, Key> keys_;
};

/// ONE key for every listed ID. Simpler, and the weaker design: any ECU that
/// holds the key can forge every other ID. Exists so the evaluation can show
/// exactly that difference.
class SharedKeyProvider final : public KeyProvider {
public:
    SharedKeyProvider(const Key& key, std::vector<std::uint32_t> ids);
    [[nodiscard]] std::optional<Key> key_for(std::uint32_t can_id) const override;

private:
    Key key_;
    std::vector<std::uint32_t> ids_;
};

/// A view of another provider limited to some IDs: what a single ECU is given.
/// An ECU's signer gets only its own ID(s).
class RestrictedKeyProvider final : public KeyProvider {
public:
    RestrictedKeyProvider(std::shared_ptr<const KeyProvider> base,
                          std::vector<std::uint32_t> allowed_ids);
    [[nodiscard]] std::optional<Key> key_for(std::uint32_t can_id) const override;

private:
    std::shared_ptr<const KeyProvider> base_;
    std::vector<std::uint32_t> allowed_;
};

}  // namespace securecan
