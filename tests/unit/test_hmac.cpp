#include <gtest/gtest.h>

#include <string>
#include <vector>

#include <securecan/security/Hmac.hpp>

using namespace securecan;

namespace {

std::string hex(const Digest& d) {
    static const char* digits = "0123456789abcdef";
    std::string s;
    for (const auto b : d) {
        s += digits[b >> 4];
        s += digits[b & 0x0F];
    }
    return s;
}

std::vector<std::uint8_t> bytes(const std::string& s) { return {s.begin(), s.end()}; }

std::vector<std::uint8_t> repeat(std::uint8_t v, std::size_t n) { return std::vector<std::uint8_t>(n, v); }

std::vector<std::uint8_t> pattern(std::size_t n) {  // i % 251, used by the padding-boundary vectors
    std::vector<std::uint8_t> out(n);
    for (std::size_t i = 0; i < n; ++i) out[i] = static_cast<std::uint8_t>(i % 251);
    return out;
}

}  // namespace

// ----------------------------------------------------- SHA-256 (FIPS 180-4)

TEST(Sha256, NistVectors) {
    EXPECT_EQ(hex(sha256(bytes(""))),
              "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
    EXPECT_EQ(hex(sha256(bytes("abc"))),
              "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
    EXPECT_EQ(hex(sha256(bytes("abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"))),
              "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1");
}

TEST(Sha256, OneMillionAs) {
    EXPECT_EQ(hex(sha256(repeat('a', 1'000'000))),
              "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0");
}

TEST(Sha256, PaddingBoundaryLengths) {
    // Lengths either side of the 56-byte padding limit and the 64-byte block size.
    // Expected values were produced by Python's hashlib.
    EXPECT_EQ(hex(sha256(pattern(55))), "463eb28e72f82e0a96c0a4cc53690c571281131f672aa229e0d45ae59b598b59");
    EXPECT_EQ(hex(sha256(pattern(56))), "da2ae4d6b36748f2a318f23e7ab1dfdf45acdc9d049bd80e59de82a60895f562");
    EXPECT_EQ(hex(sha256(pattern(63))), "29af2686fd53374a36b0846694cc342177e428d1647515f078784d69cdb9e488");
    EXPECT_EQ(hex(sha256(pattern(64))), "fdeab9acf3710362bd2658cdc9a29e8f9c757fcf9811603a8c447cd1d9151108");
    EXPECT_EQ(hex(sha256(pattern(65))), "4bfd2c8b6f1eec7a2afeb48b934ee4b2694182027e6d0fc075074f2fabb31781");
    EXPECT_EQ(hex(sha256(pattern(119))), "da18797ed7c3a777f0847f429724a2d8cd5138e6ed2895c3fa1a6d39d18f7ec6");
    EXPECT_EQ(hex(sha256(pattern(120))), "f52b23db1fbb6ded89ef42a23ce0c8922c45f25c50b568a93bf1c075420bbb7c");
    EXPECT_EQ(hex(sha256(pattern(128))), "471fb943aa23c511f6f72f8d1652d9c880cfa392ad80503120547703e56a2be5");
}

TEST(Sha256, IncrementalUpdatesMatchOneShotForEverySplit) {
    const auto data = pattern(200);
    const Digest whole = sha256(data);
    for (std::size_t split = 0; split <= data.size(); ++split) {
        Sha256 s;
        s.update(data.data(), split);
        s.update(data.data() + split, data.size() - split);
        EXPECT_TRUE(s.finish() == whole);
    }
}

TEST(Sha256, ResetAllowsReuse) {
    Sha256 s;
    s.update(reinterpret_cast<const std::uint8_t*>("abc"), 3);
    (void)s.finish();
    s.reset();
    s.update(reinterpret_cast<const std::uint8_t*>("abc"), 3);
    EXPECT_EQ(hex(s.finish()), "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
}

// --------------------------------------------------- HMAC-SHA256 (RFC 4231)

TEST(HmacSha256, Rfc4231Case1) {
    EXPECT_EQ(hex(hmac_sha256(repeat(0x0b, 20), bytes("Hi There"))),
              "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7");
}

TEST(HmacSha256, Rfc4231Case2ShortKey) {
    EXPECT_EQ(hex(hmac_sha256(bytes("Jefe"), bytes("what do ya want for nothing?"))),
              "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843");
}

TEST(HmacSha256, Rfc4231Case3) {
    EXPECT_EQ(hex(hmac_sha256(repeat(0xaa, 20), repeat(0xdd, 50))),
              "773ea91e36800e46854db8ebd09181a72959098b3ef8c122d9635514ced565fe");
}

TEST(HmacSha256, Rfc4231Case4) {
    std::vector<std::uint8_t> key;
    for (std::uint8_t i = 1; i <= 25; ++i) key.push_back(i);
    EXPECT_EQ(hex(hmac_sha256(key, repeat(0xcd, 50))),
              "82558a389a443c0ea4cc819899f2083a85f0faa3e578f8077a2e3ff46729665b");
}

TEST(HmacSha256, Rfc4231Case6KeyLongerThanTheBlockIsHashedFirst) {
    EXPECT_EQ(hex(hmac_sha256(repeat(0xaa, 131),
                              bytes("Test Using Larger Than Block-Size Key - Hash Key First"))),
              "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54");
}

TEST(HmacSha256, Rfc4231Case7) {
    EXPECT_EQ(hex(hmac_sha256(repeat(0xaa, 131),
                              bytes("This is a test using a larger than block-size key and a larger "
                                    "than block-size data. The key needs to be hashed before being "
                                    "used by the HMAC algorithm."))),
              "9b09ffa71b942fcb27635fbcd5b0e944bfdc63644f0713938a7f51535c3a35e2");
}

TEST(HmacSha256, EmptyKeyAndMessageAreLegal) {
    // Python: hmac.new(b'', b'', sha256).hexdigest()
    EXPECT_EQ(hex(hmac_sha256(std::vector<std::uint8_t>{}, std::vector<std::uint8_t>{})),
              "b613679a0814d9ec772f95d778c35fc5ff1697c493715653c6c712144292c5ad");
}

TEST(HmacSha256, DifferentKeysOrMessagesGiveDifferentTags) {
    const auto key = repeat(1, 32);
    const auto msg = bytes("frame");
    const Digest base = hmac_sha256(key, msg);
    auto key2 = key;
    key2[31] ^= 1;
    auto msg2 = msg;
    msg2[0] ^= 1;
    EXPECT_FALSE(base == hmac_sha256(key2, msg));
    EXPECT_FALSE(base == hmac_sha256(key, msg2));
}

// -------------------------------------------------------------- comparison

TEST(ConstantTimeEqual, ComparesEveryByte) {
    const std::uint8_t a[4] = {1, 2, 3, 4};
    std::uint8_t b[4] = {1, 2, 3, 4};
    EXPECT_TRUE(constant_time_equal(a, b, 4));
    for (std::size_t i = 0; i < 4; ++i) {
        std::uint8_t c[4] = {1, 2, 3, 4};
        c[i] ^= 0x80;  // a difference in ANY position, first or last, must be seen
        EXPECT_FALSE(constant_time_equal(a, c, 4));
    }
    EXPECT_TRUE(constant_time_equal(a, b, 0));  // nothing to compare
    b[3] = 9;
    EXPECT_TRUE(constant_time_equal(a, b, 3));  // only the first n bytes count
}
