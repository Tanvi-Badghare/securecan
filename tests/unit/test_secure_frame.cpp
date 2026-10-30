#include <gtest/gtest.h>

#include <securecan/bus/JsonLogger.hpp>
#include <securecan/bus/SignalCodec.hpp>
#include <securecan/security/SecureFrame.hpp>

using namespace securecan;

namespace {

Message sample_engine() {
    Message m = encode(EngineSignals{12000.0, 87.5, 312.45, 7, 9});
    m.timestamp_us = 1234;
    m.sender = 1;
    return m;
}

std::string hex(const std::vector<std::uint8_t>& v) {
    static const char* digits = "0123456789abcdef";
    std::string s;
    for (const auto b : v) {
        s += digits[b >> 4];
        s += digits[b & 0x0F];
    }
    return s;
}

}  // namespace

TEST(MessageAuth, AMessageHasNoTrailerByDefault) {
    EXPECT_FALSE(Message{}.auth.has_value());
}

TEST(MessageAuth, EqualityIncludesTheTrailer) {
    Message a = sample_engine();
    Message b = a;
    EXPECT_TRUE(a == b);
    b.auth = AuthTag{1, {1, 2, 3, 4}};
    EXPECT_TRUE(a != b);
    a.auth = AuthTag{1, {1, 2, 3, 4}};
    EXPECT_TRUE(a == b);
    a.auth->counter = 2;
    EXPECT_TRUE(a != b);
    a.auth->counter = 1;
    a.auth->mac[3] ^= 1;
    EXPECT_TRUE(a != b);
}

TEST(SecureFrame, FromMessageNeedsATrailer) {
    EXPECT_FALSE(SecureFrame::from_message(sample_engine()).has_value());
}

TEST(SecureFrame, SplitsAndRejoinsWithoutLoss) {
    Message m = sample_engine();
    m.auth = AuthTag{77, {9, 8, 7, 6}};

    const auto f = SecureFrame::from_message(m);
    ASSERT_TRUE(f.has_value());
    EXPECT_FALSE(f->frame.auth.has_value());  // the trailer lives in `tag` only
    EXPECT_EQ(f->tag.counter, 77u);
    EXPECT_EQ(f->frame.id, 0x110u);
    EXPECT_EQ(f->frame.sender, 1u);
    EXPECT_EQ(f->frame.timestamp_us, 1234u);
    EXPECT_TRUE(f->to_message() == m);
}

TEST(SecureFrame, MacInputLayoutIsExactlyAsDocumented) {
    // version 01 | id 0x110 LE = 10 01 00 00 | dlc 08 | data | counter 5 LE = 05 00 00 00
    const auto bytes = SecureFrame::mac_input(sample_engine(), 5);
    EXPECT_EQ(hex(bytes), "011001000008e02eaf070d7a000905000000");
}

TEST(SecureFrame, MacInputCoversOnlyTheFirstDlcDataBytes) {
    Message m = encode(BrakeSignals{87.3, true, 42});  // dlc 4
    const auto before = SecureFrame::mac_input(m, 1);
    m.data[6] = 0xFF;  // padding beyond dlc: not part of the frame
    EXPECT_EQ(SecureFrame::mac_input(m, 1), before);
    EXPECT_EQ(hex(before), "0100010000046903012a01000000");
}

TEST(SecureFrame, MacInputChangesWithIdDlcDataAndCounter) {
    const Message base = sample_engine();
    const auto ref = SecureFrame::mac_input(base, 5);

    Message id = base;
    id.id = 0x111;
    Message dlc = base;
    dlc.dlc = 7;
    Message data = base;
    data.data[0] ^= 1;
    EXPECT_NE(SecureFrame::mac_input(id, 5), ref);
    EXPECT_NE(SecureFrame::mac_input(dlc, 5), ref);
    EXPECT_NE(SecureFrame::mac_input(data, 5), ref);
    EXPECT_NE(SecureFrame::mac_input(base, 6), ref);
}

TEST(SecureFrame, MacInputIgnoresTimestampAndSender) {
    Message a = sample_engine();
    Message b = a;
    b.timestamp_us = 999'999;  // the bus assigns this
    b.sender = 200;            // does not exist on a real wire
    EXPECT_EQ(SecureFrame::mac_input(a, 5), SecureFrame::mac_input(b, 5));
}

TEST(SecureFrame, OversizedDlcCannotOverrunTheInput) {
    Message m = sample_engine();
    m.dlc = 200;
    EXPECT_EQ(SecureFrame::mac_input(m, 1).size(), 6u + kMaxDlc + 4u);
}

TEST(JsonLoggerAuth, TrailerIsLoggedOnlyWhenPresent) {
    Message m = sample_engine();
    m.timestamp_us = 120000;
    const std::string plain = JsonLogger::format(m);
    EXPECT_EQ(plain.find("auth"), std::string::npos);  // existing lines unchanged

    m.auth = AuthTag{5, {0x1C, 0x71, 0x95, 0x2E}};
    const std::string with = JsonLogger::format(m);
    EXPECT_NE(with.find(R"("auth":{"counter":5,"mac":"1C71952E"}})"), std::string::npos);
    EXPECT_EQ(with.back(), '}');
}
