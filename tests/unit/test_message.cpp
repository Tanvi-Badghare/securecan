#include <gtest/gtest.h>

#include <securecan/bus/Message.hpp>

using namespace securecan;

TEST(Message, DefaultConstructedIsZeroed) {
    const Message m;
    EXPECT_EQ(m.id, 0u);
    EXPECT_EQ(m.dlc, 0u);
    EXPECT_EQ(m.timestamp_us, 0u);
    EXPECT_EQ(m.sender, 0u);
    for (const auto b : m.data) EXPECT_EQ(b, 0u);
}

TEST(Message, ValidityChecksIdAndDlc) {
    Message m;
    m.id = kMaxStandardId;
    m.dlc = kMaxDlc;
    EXPECT_TRUE(m.is_valid());

    m.id = kMaxStandardId + 1;  // 12 bits: cannot exist on a standard frame
    EXPECT_FALSE(m.is_valid());

    m.id = 0x100;
    m.dlc = static_cast<std::uint8_t>(kMaxDlc + 1);
    EXPECT_FALSE(m.is_valid());
}

TEST(Message, EqualityIgnoresBytesBeyondDlc) {
    Message a;
    a.id = 0x110;
    a.dlc = 2;
    a.data[0] = 0xAA;
    a.data[1] = 0xBB;
    Message b = a;
    b.data[5] = 0xFF;  // padding, not part of the frame
    EXPECT_TRUE(a == b);
    EXPECT_FALSE(a != b);
}

TEST(Message, EqualityDetectsPayloadDifferenceWithinDlc) {
    Message a;
    a.id = 0x110;
    a.dlc = 3;
    Message b = a;
    b.data[2] = 1;
    EXPECT_TRUE(a != b);
}

TEST(Message, EqualityComparesIdTimestampAndSender) {
    Message a;
    a.id = 0x100;
    Message b = a;
    EXPECT_TRUE(a == b);

    b.id = 0x101;
    EXPECT_TRUE(a != b);
    b = a;
    b.timestamp_us = 1;
    EXPECT_TRUE(a != b);
    b = a;
    b.sender = 9;
    EXPECT_TRUE(a != b);
}
