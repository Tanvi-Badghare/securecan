#include <gtest/gtest.h>

#include <memory>
#include <stdexcept>
#include <string>

#include <securecan/security/KeyProvider.hpp>

using namespace securecan;

namespace {

std::string hex(const Key& k) {
    static const char* digits = "0123456789abcdef";
    std::string s;
    for (const auto b : k) {
        s += digits[b >> 4];
        s += digits[b & 0x0F];
    }
    return s;
}

Key counting_key() {
    Key k{};
    for (std::size_t i = 0; i < k.size(); ++i) k[i] = static_cast<std::uint8_t>(i);
    return k;
}

}  // namespace

TEST(KeyDerivation, MatchesIndependentlyComputedValues) {
    // Expected values from Python: hmac.new(master, b"securecan/key/v1" + id.to_bytes(4, "little"), sha256)
    EXPECT_EQ(hex(derive_key(counting_key(), 0x110)),
              "522b3879b30383b38c1a405897e22f004bac869fae52528ad7aa55917f6607b4");
    EXPECT_EQ(hex(derive_key(counting_key(), 0x100)),
              "f477f464b315d513f4f4948abbdcf59cd1e350fa0d06e53eb3f6ad61095f5b22");
}

TEST(KeyDerivation, DifferentIdsOrMastersGiveDifferentKeys) {
    const Key m = counting_key();
    Key other = m;
    other[0] ^= 1;
    EXPECT_FALSE(derive_key(m, 0x110) == derive_key(m, 0x111));
    EXPECT_FALSE(derive_key(m, 0x110) == derive_key(other, 0x110));
    EXPECT_TRUE(derive_key(m, 0x110) == derive_key(m, 0x110));  // deterministic
}

TEST(KeyFromSeed, MatchesIndependentlyComputedValuesAndIsDeterministic) {
    EXPECT_EQ(hex(key_from_seed(1)), "05411260d28e8b869b9fc5bd236ab380602ccd953f50095f9126519b1bf01bbb");
    EXPECT_EQ(hex(key_from_seed(42)), "1faf09412132e1f65457db4e8bcc26b5c421a6ace1f5742d036f1fb142f69a5b");
    EXPECT_TRUE(key_from_seed(7) == key_from_seed(7));
    EXPECT_FALSE(key_from_seed(7) == key_from_seed(8));
}

TEST(PerIdKeyProvider, GivesEachListedIdItsOwnKeyAndNothingElse) {
    const PerIdKeyProvider p(counting_key(), {0x100, 0x110});
    const auto a = p.key_for(0x100);
    const auto b = p.key_for(0x110);
    ASSERT_TRUE(a.has_value());
    ASSERT_TRUE(b.has_value());
    EXPECT_FALSE(*a == *b);
    EXPECT_TRUE(*b == derive_key(counting_key(), 0x110));
    EXPECT_FALSE(p.key_for(0x120).has_value());  // not listed: no key, cannot sign or verify
}

TEST(SharedKeyProvider, GivesTheSameKeyForEveryListedId) {
    const Key k = key_from_seed(3);
    const SharedKeyProvider p(k, {0x100, 0x110});
    ASSERT_TRUE(p.key_for(0x100).has_value());
    EXPECT_TRUE(*p.key_for(0x100) == k);
    EXPECT_TRUE(*p.key_for(0x110) == k);
    EXPECT_FALSE(p.key_for(0x120).has_value());
}

TEST(RestrictedKeyProvider, ExposesOnlyTheAllowedIds) {
    auto base = std::make_shared<PerIdKeyProvider>(counting_key(), std::vector<std::uint32_t>{0x100, 0x110, 0x120});
    const RestrictedKeyProvider r(base, {0x110});
    ASSERT_TRUE(r.key_for(0x110).has_value());
    EXPECT_TRUE(*r.key_for(0x110) == *base->key_for(0x110));
    EXPECT_FALSE(r.key_for(0x100).has_value());  // exists in the base, but this holder may not have it
    EXPECT_FALSE(r.key_for(0x120).has_value());
}

TEST(RestrictedKeyProvider, RejectsANullBase) {
    EXPECT_THROW(RestrictedKeyProvider(nullptr, {0x100}), std::invalid_argument);
}
