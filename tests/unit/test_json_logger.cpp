#include <gtest/gtest.h>

#include <filesystem>
#include <fstream>
#include <stdexcept>
#include <string>
#include <vector>

#include <securecan/bus/JsonLogger.hpp>
#include <securecan/bus/SignalCodec.hpp>

using namespace securecan;

namespace {

std::vector<std::string> read_lines(const std::filesystem::path& p) {
    std::ifstream in(p);
    std::vector<std::string> lines;
    std::string line;
    while (std::getline(in, line)) lines.push_back(line);
    return lines;
}

}  // namespace

TEST(JsonLogger, EngineLineMatchesGoldenFormat) {
    Message m = encode(EngineSignals{12000.0, 87.5, 312.45, 7, 9});
    m.timestamp_us = 120000;
    m.sender = 1;

    const std::string expected =
        R"({"t_us":120000,"id":"0x110","name":"ENGINE_STATUS","sender":1,"dlc":8,)"
        R"("data":"E0 2E AF 07 0D 7A 00 09",)"
        R"("signals":{"rpm":12000,"throttle_pct":87.5,"speed_kph":312.45,"gear":7,"counter":9}})";
    EXPECT_EQ(JsonLogger::format(m), expected);
}

TEST(JsonLogger, BrakeLineMatchesGoldenFormat) {
    Message m = encode(BrakeSignals{87.3, true, 42});
    m.timestamp_us = 5;
    m.sender = 2;

    const std::string expected =
        R"({"t_us":5,"id":"0x100","name":"BRAKE_STATUS","sender":2,"dlc":4,)"
        R"("data":"69 03 01 2A",)"
        R"("signals":{"pressure_bar":87.3,"brake_on":true,"counter":42}})";
    EXPECT_EQ(JsonLogger::format(m), expected);
}

TEST(JsonLogger, UnknownFrameHasNullSignals) {
    Message m;
    m.id = 0x7AB;
    m.dlc = 2;
    m.data[0] = 0x01;
    m.data[1] = 0xFF;
    m.sender = 200;

    const std::string expected =
        R"({"t_us":0,"id":"0x7AB","name":"UNKNOWN","sender":200,"dlc":2,)"
        R"("data":"01 FF","signals":null})";
    EXPECT_EQ(JsonLogger::format(m), expected);
}

TEST(JsonLogger, CorruptKnownFrameHasNullSignals) {
    Message m = encode(EngineSignals{1000.0, 10.0, 50.0, 1, 0});
    m.data[3] = 99;  // illegal gear
    const std::string line = JsonLogger::format(m);
    EXPECT_NE(line.find(R"("signals":null)"), std::string::npos);
    EXPECT_NE(line.find(R"("name":"ENGINE_STATUS")"), std::string::npos);
}

TEST(JsonLogger, WritesOneLinePerPublishedFrame) {
    const auto path = std::filesystem::temp_directory_path() / "securecan_logger_test.jsonl";
    std::filesystem::remove(path);
    {
        TimestampUs now = 0;
        Bus bus([&] { return now; });
        JsonLogger logger(bus, path.string());
        for (int i = 0; i < 3; ++i) {
            now = static_cast<TimestampUs>(i) * 10'000;
            bus.publish(encode(BrakeSignals{0.0, false, static_cast<std::uint8_t>(i)}));
        }
        logger.flush();
        EXPECT_EQ(logger.lines_written(), 3u);
    }

    const auto lines = read_lines(path);
    ASSERT_EQ(lines.size(), 3u);
    EXPECT_NE(lines[0].find(R"("t_us":0,)"), std::string::npos);
    EXPECT_NE(lines[2].find(R"("t_us":20000,)"), std::string::npos);
    std::filesystem::remove(path);
}

TEST(JsonLogger, StopsLoggingWhenDestroyed) {
    const auto path = std::filesystem::temp_directory_path() / "securecan_logger_test2.jsonl";
    Bus bus;
    {
        JsonLogger logger(bus, path.string());
        bus.publish(encode(BrakeSignals{}));
    }
    EXPECT_EQ(bus.subscriber_count(), 0u);
    EXPECT_NO_THROW(bus.publish(encode(BrakeSignals{})));  // must not touch the dead logger
    std::filesystem::remove(path);
}

TEST(JsonLogger, ThrowsIfFileCannotBeOpened) {
    Bus bus;
    EXPECT_THROW(JsonLogger(bus, "/this/directory/does/not/exist/log.jsonl"), std::runtime_error);
}
