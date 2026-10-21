#include <gtest/gtest.h>

#include <cmath>
#include <filesystem>
#include <fstream>
#include <limits>
#include <sstream>
#include <stdexcept>
#include <string>
#include <vector>

#include <securecan/bus/SignalCodec.hpp>
#include <securecan/ecu/SteeringECU.hpp>
#include <securecan/sim/DemoScenario.hpp>
#include <securecan/sim/TelemetryReplay.hpp>

using namespace securecan;

#ifndef SECURECAN_FIXTURE_DIR
#error "SECURECAN_FIXTURE_DIR must be defined by tests/CMakeLists.txt"
#endif

namespace {

const char* kHeader = "t_s,speed_kph,rpm,throttle_pct,brake,gear,x_m,y_m\n";

std::vector<VehicleState> parse(const std::string& text, LoadReport* rep = nullptr) {
    std::istringstream in(text);
    return parse_telemetry_csv(in, rep);
}

/// Returns the exception message, or an empty string if nothing was thrown.
std::string error_of(const std::string& text) {
    try {
        parse(text);
    } catch (const std::runtime_error& e) {
        return e.what();
    }
    return {};
}

bool contains(const std::string& haystack, const std::string& needle) {
    return haystack.find(needle) != std::string::npos;
}

/// Constant-speed circular path starting at the origin heading +x.
std::vector<VehicleState> circle(double radius_m, double speed_kph, bool left, int n = 60) {
    const double v = speed_kph / 3.6;
    const double w = v / radius_m;
    const double dt = 0.1;
    std::vector<VehicleState> rows;
    for (int i = 0; i < n; ++i) {
        VehicleState s;
        s.t_s = i * dt;
        s.speed_kph = speed_kph;
        s.x_m = radius_m * std::sin(w * s.t_s);
        s.y_m = (left ? 1.0 : -1.0) * radius_m * (1.0 - std::cos(w * s.t_s));
        rows.push_back(s);
    }
    return rows;
}

}  // namespace

// ------------------------------------------------------------------ parsing

TEST(ReplayParse, AcceptsAnyColumnOrderAndIgnoresExtraColumns) {
    const std::string text =
        "gear,brake,y_m,x_m,t_s,rpm,speed_kph,throttle_pct,lap\n"
        "5,1,2.5,1.5,0.0,9000,250.5,40,7\n"
        "6,0,3.5,2.5,0.5,9500,260.5,80,7\n"
        "6,0,4.5,3.5,1.0,9900,270.0,90,7\n";
    LoadReport rep;
    const auto rows = parse(text, &rep);
    ASSERT_EQ(rows.size(), 3u);
    EXPECT_EQ(rows[0].gear, 5);
    EXPECT_TRUE(rows[0].brake_on);
    EXPECT_FALSE(rows[1].brake_on);
    EXPECT_EQ(rows[0].speed_kph, 250.5);
    EXPECT_EQ(rows[0].rpm, 9000.0);
    EXPECT_EQ(rows[0].throttle_pct, 40.0);
    EXPECT_EQ(rows[0].x_m, 1.5);
    EXPECT_EQ(rows[0].y_m, 2.5);
    EXPECT_EQ(rep.rows_read, 3u);
    EXPECT_EQ(rep.rows_used, 3u);
}

TEST(ReplayParse, HeaderNamesAreCaseInsensitive) {
    const auto rows = parse(
        "T_S,Speed_KPH,RPM,Throttle_Pct,BRAKE,Gear,X_m,Y_m\n"
        "0,1,2,3,0,1,0,0\n0.1,1,2,3,0,1,0,0\n0.2,1,2,3,0,1,0,0\n");
    EXPECT_EQ(rows.size(), 3u);
}

TEST(ReplayParse, ToleratesCrlfBomAndWhitespace) {
    const std::string text =
        "\xEF\xBB\xBF t_s , speed_kph,rpm,throttle_pct,brake,gear,x_m,y_m\r\n"
        "0.0, 100 ,8000,50,0,4,0,0\r\n"
        "\r\n"
        "0.1,101,8100,50,0,4,1,0\r\n"
        "0.2,102,8200,50,0,4,2,0\r\n";
    const auto rows = parse(text);
    ASSERT_EQ(rows.size(), 3u);
    EXPECT_EQ(rows[0].speed_kph, 100.0);
    EXPECT_EQ(rows[2].x_m, 2.0);
}

TEST(ReplayParse, BrakeAcceptsNumbersAndWords) {
    const auto rows = parse(std::string(kHeader) +
                            "0.0,1,1,1,True,1,0,0\n"
                            "0.1,1,1,1,false,1,0,0\n"
                            "0.2,1,1,1,1,1,0,0\n"
                            "0.3,1,1,1,0,1,0,0\n");
    ASSERT_EQ(rows.size(), 4u);
    EXPECT_TRUE(rows[0].brake_on);
    EXPECT_FALSE(rows[1].brake_on);
    EXPECT_TRUE(rows[2].brake_on);
    EXPECT_FALSE(rows[3].brake_on);
}

TEST(ReplayParse, ShiftsTimeSoTheFirstRowIsZero) {
    LoadReport rep;
    const auto rows = parse(std::string(kHeader) +
                            "812.5,1,1,1,0,1,0,0\n"
                            "813.0,1,1,1,0,1,0,0\n"
                            "814.5,1,1,1,0,1,0,0\n",
                            &rep);
    EXPECT_EQ(rows[0].t_s, 0.0);
    EXPECT_NEAR(rows[1].t_s, 0.5, 1e-9);
    EXPECT_NEAR(rows[2].t_s, 2.0, 1e-9);
    EXPECT_NEAR(rep.duration_s, 2.0, 1e-9);
}

TEST(ReplayParse, MissingColumnThrowsAndNamesIt) {
    const std::string msg = error_of("t_s,speed_kph,throttle_pct,brake,gear,x_m,y_m\n0,1,1,0,1,0,0\n");
    EXPECT_FALSE(msg.empty());
    EXPECT_TRUE(contains(msg, "rpm"));
}

TEST(ReplayParse, UnparsableTextThrowsWithTheLineNumber) {
    const std::string msg = error_of(std::string(kHeader) +
                                     "0.0,1,1,1,0,1,0,0\n"
                                     "0.1,fast,1,1,0,1,0,0\n"
                                     "0.2,1,1,1,0,1,0,0\n");
    EXPECT_TRUE(contains(msg, "line 3"));
    EXPECT_TRUE(contains(msg, "speed_kph"));
    EXPECT_TRUE(contains(msg, "fast"));
}

TEST(ReplayParse, ShortRowThrows) {
    const std::string msg = error_of(std::string(kHeader) + "0.0,1,1,1\n");
    EXPECT_TRUE(contains(msg, "line 2"));
    EXPECT_TRUE(contains(msg, "fields"));
}

TEST(ReplayParse, DropsEmptyAndNonFiniteRowsAndReportsThem) {
    LoadReport rep;
    const auto rows = parse(std::string(kHeader) +
                            "0.0,100,8000,50,0,4,0,0\n"
                            "0.1,,8000,50,0,4,1,0\n"          // empty speed
                            "0.2,nan,8000,50,0,4,2,0\n"       // NaN speed
                            "0.3,inf,8000,50,0,4,3,0\n"       // infinite speed
                            "0.4,104,8000,50,0,4,4,0\n"
                            "0.5,105,8000,50,0,4,5,0\n"
                            "0.6,106,8000,50,0,4,6,0\n",
                            &rep);
    EXPECT_EQ(rows.size(), 4u);
    EXPECT_EQ(rep.rows_read, 7u);
    EXPECT_EQ(rep.rows_used, 4u);
    EXPECT_EQ(rep.rows_dropped_invalid, 3u);
}

TEST(ReplayParse, DropsRowsWhoseTimeDoesNotAdvance) {
    LoadReport rep;
    const auto rows = parse(std::string(kHeader) +
                            "0.0,1,1,1,0,1,0,0\n"
                            "0.1,1,1,1,0,1,0,0\n"
                            "0.1,2,2,2,0,1,0,0\n"   // duplicate time
                            "0.05,3,3,3,0,1,0,0\n"  // goes backwards
                            "0.2,1,1,1,0,1,0,0\n"
                            "0.3,1,1,1,0,1,0,0\n",
                            &rep);
    EXPECT_EQ(rows.size(), 4u);
    EXPECT_EQ(rep.rows_dropped_non_monotonic, 2u);
    for (std::size_t i = 1; i < rows.size(); ++i) EXPECT_GT(rows[i].t_s, rows[i - 1].t_s);
}

TEST(ReplayParse, ClampsOutOfRangeValuesAndCountsThem) {
    LoadReport rep;
    const auto rows = parse(std::string(kHeader) +
                            "0.0,450,20000,120,0,11,0,0\n"   // speed, rpm, throttle, gear
                            "0.1,-5,1000,50,0,3,0,0\n"       // negative speed
                            "0.2,100,1000,50,0,3,0,0\n",
                            &rep);
    ASSERT_EQ(rows.size(), 3u);
    EXPECT_EQ(rows[0].speed_kph, 400.0);
    EXPECT_EQ(rows[0].rpm, 15000.0);
    EXPECT_EQ(rows[0].throttle_pct, 100.0);
    EXPECT_EQ(rows[0].gear, 8);
    EXPECT_EQ(rows[1].speed_kph, 0.0);
    EXPECT_EQ(rep.values_clamped, 5u);
}

TEST(ReplayParse, TooFewUsableRowsAndEmptyInputThrow) {
    EXPECT_THROW(parse(""), std::runtime_error);
    EXPECT_THROW(parse(kHeader), std::runtime_error);
    EXPECT_THROW(parse(std::string(kHeader) + "0,1,1,1,0,1,0,0\n0.1,1,1,1,0,1,0,0\n"),
                 std::runtime_error);
}

// --------------------------------------------------------------- derivation

TEST(ReplayDerive, StraightLineHasZeroSteering) {
    std::vector<VehicleState> rows;
    for (int i = 0; i < 40; ++i) {
        VehicleState s;
        s.t_s = i * 0.1;
        s.speed_kph = 200.0;
        s.x_m = i * 5.56;
        rows.push_back(s);
    }
    derive_channels(rows);
    for (const auto& r : rows) EXPECT_NEAR(r.steering_deg, 0.0, 1e-6);
}

TEST(ReplayDerive, LeftCircleMatchesTheBicycleModel) {
    auto rows = circle(50.0, 72.0, true);
    derive_channels(rows);

    const ReplayConfig cfg;
    const double expected = std::atan(cfg.wheelbase_m / 50.0) * cfg.steering_ratio * 180.0 /
                            3.14159265358979323846;  // ~49.4 deg
    for (std::size_t i = 6; i + 6 < rows.size(); ++i) {
        EXPECT_NEAR(rows[i].steering_deg, expected, 1.5);
    }
}

TEST(ReplayDerive, RightCircleGivesNegativeSteering) {
    auto rows = circle(50.0, 72.0, false);
    derive_channels(rows);
    for (std::size_t i = 6; i + 6 < rows.size(); ++i) EXPECT_LT(rows[i].steering_deg, -40.0);
}

TEST(ReplayDerive, SteeringIsClampedToTheCodecRange) {
    auto rows = circle(3.0, 36.0, true);  // absurdly tight: raw angle ~600 deg
    derive_channels(rows);
    for (const auto& r : rows) {
        EXPECT_LE(r.steering_deg, 270.0);
        EXPECT_GE(r.steering_deg, -270.0);
    }
    EXPECT_EQ(rows[20].steering_deg, 270.0);
}

TEST(ReplayDerive, BrakePressureComesFromDecelerationOnlyWhileBraking) {
    std::vector<VehicleState> rows;
    for (int i = 0; i <= 20; ++i) {
        VehicleState s;
        s.t_s = i * 0.1;
        s.speed_kph = 300.0 - 10.0 * i;  // 300 -> 100 km/h in 2 s = 27.78 m/s^2
        s.x_m = i * 5.0;
        s.brake_on = true;
        rows.push_back(s);
    }
    auto braking = rows;
    derive_channels(braking);
    const ReplayConfig cfg;
    const double expected = cfg.brake_min_bar + cfg.brake_bar_per_mps2 * (200.0 / 3.6 / 2.0);
    for (std::size_t i = 1; i + 1 < braking.size(); ++i) {
        EXPECT_NEAR(braking[i].brake_pressure_bar, expected, 0.5);
    }

    auto released = rows;
    for (auto& r : released) r.brake_on = false;
    derive_channels(released);
    for (const auto& r : released) EXPECT_EQ(r.brake_pressure_bar, 0.0);
}

TEST(ReplayDerive, BrakeFlagWithoutDecelerationGivesTheMinimumPressure) {
    std::vector<VehicleState> rows;
    for (int i = 0; i < 10; ++i) {
        VehicleState s;
        s.t_s = i * 0.1;
        s.speed_kph = 150.0;
        s.x_m = i * 4.0;
        s.brake_on = true;
        rows.push_back(s);
    }
    derive_channels(rows);
    for (const auto& r : rows) EXPECT_NEAR(r.brake_pressure_bar, ReplayConfig{}.brake_min_bar, 1e-9);
}

TEST(ReplayDerive, StationaryCarGivesFiniteZeroSteering) {
    std::vector<VehicleState> rows;
    for (int i = 0; i < 20; ++i) {
        VehicleState s;
        s.t_s = i * 0.1;  // speed 0, position constant
        rows.push_back(s);
    }
    derive_channels(rows);
    for (const auto& r : rows) {
        EXPECT_TRUE(std::isfinite(r.steering_deg));
        EXPECT_TRUE(std::isfinite(r.brake_pressure_bar));
        EXPECT_EQ(r.steering_deg, 0.0);
    }
}

TEST(ReplayDerive, RejectsNonIncreasingTimeAndNonPhysicalConfig) {
    std::vector<VehicleState> dup(3);
    dup[0].t_s = 0.0;
    dup[1].t_s = 0.1;
    dup[2].t_s = 0.1;
    EXPECT_THROW(derive_channels(dup), std::invalid_argument);

    auto rows = circle(50.0, 72.0, true, 10);
    ReplayConfig bad;
    bad.wheelbase_m = 0.0;
    EXPECT_THROW(derive_channels(rows, bad), std::invalid_argument);
    bad = ReplayConfig{};
    bad.max_steering_deg = 300.0;  // beyond what the codec can carry
    EXPECT_THROW(derive_channels(rows, bad), std::invalid_argument);
    bad = ReplayConfig{};
    bad.max_brake_bar = 250.0;
    EXPECT_THROW(derive_channels(rows, bad), std::invalid_argument);
    bad = ReplayConfig{};
    bad.smoothing_half_window = -1;
    EXPECT_THROW(derive_channels(rows, bad), std::invalid_argument);
    bad = ReplayConfig{};
    bad.steering_ratio = std::numeric_limits<double>::quiet_NaN();
    EXPECT_THROW(derive_channels(rows, bad), std::invalid_argument);
}

// --------------------------------------------------------------- file level

TEST(ReplayFile, FixtureLoadsShiftsTimeAndIgnoresTheExtraColumn) {
    LoadReport rep;
    const auto rows = load_telemetry_csv(std::string(SECURECAN_FIXTURE_DIR) + "/test_telemetry.csv",
                                         ReplayConfig{}, &rep);
    ASSERT_EQ(rows.size(), 12u);
    EXPECT_EQ(rows[0].t_s, 0.0);  // file starts at t = 100.0
    EXPECT_NEAR(rep.duration_s, 1.1, 1e-9);
    EXPECT_EQ(rep.rows_dropped_invalid, 0u);
    EXPECT_EQ(rep.values_clamped, 0u);

    EXPECT_FALSE(rows[0].brake_on);
    EXPECT_TRUE(rows[11].brake_on);
    EXPECT_GT(rows[11].brake_pressure_bar, 20.0);  // derived from the hard deceleration
    EXPECT_EQ(rows[0].brake_pressure_bar, 0.0);
    EXPECT_NEAR(rows[0].steering_deg, 0.0, 1e-6);  // straight line
}

TEST(ReplayFile, MissingFileThrows) {
    EXPECT_THROW((void)load_telemetry_csv("/no/such/dir/lap.csv"), std::runtime_error);
    EXPECT_THROW((void)make_replay_source("/no/such/dir/lap.csv"), std::runtime_error);
}

// ------------------------------------------------------ round trips and glue

TEST(ReplayRoundTrip, WriteThenParseKeepsTheRawChannels) {
    const auto demo = make_demo_scenario();
    std::stringstream csv;
    write_telemetry_csv(*demo, csv, 10.0);
    const auto rows = parse_telemetry_csv(csv);

    ASSERT_EQ(rows.size(), 141u);  // 14 s at 10 Hz, inclusive
    for (const auto& r : rows) {
        const VehicleState o = demo->at(r.t_s);
        EXPECT_NEAR(r.speed_kph, o.speed_kph, 0.006);
        EXPECT_NEAR(r.rpm, o.rpm, 0.51);
        EXPECT_NEAR(r.throttle_pct, o.throttle_pct, 0.06);
        EXPECT_EQ(r.gear, o.gear);
        EXPECT_EQ(r.brake_on, o.brake_on);
        EXPECT_NEAR(r.x_m, o.x_m, 0.006);
    }
}

TEST(ReplayRoundTrip, DerivedSteeringRecoversTheScriptedCorner) {
    // The demo lap was built with the same bicycle model, so deriving steering
    // back from its x/y path is a genuine check of the derivation. The bounds
    // are sanity bounds, not exact: the demo path is piecewise-integrated and
    // the derivation smooths, which causes overshoot/lag around the corner.
    const auto demo = make_demo_scenario();
    std::stringstream csv;
    write_telemetry_csv(*demo, csv, 10.0);
    auto rows = parse_telemetry_csv(csv);
    derive_channels(rows);

    double sum_sq = 0.0;
    for (const auto& r : rows) {
        const double err = r.steering_deg - demo->at(r.t_s).steering_deg;
        sum_sq += err * err;
    }
    EXPECT_LT(std::sqrt(sum_sq / static_cast<double>(rows.size())), 6.0);  // measured ~3.8

    for (const auto& r : rows) {
        if (r.t_s < 5.0) EXPECT_NEAR(r.steering_deg, 0.0, 1.0);          // straight
        if (r.t_s > 8.8 && r.t_s < 9.4) EXPECT_GT(r.steering_deg, 40.0);  // left corner
        if (r.t_s > 12.0) EXPECT_NEAR(r.steering_deg, 0.0, 3.0);          // straight again
    }
}

TEST(ReplayRoundTrip, DerivedBrakePressureOnlyWhileBrakingAndHighestUnderHardBraking) {
    const auto demo = make_demo_scenario();
    std::stringstream csv;
    write_telemetry_csv(*demo, csv, 10.0);
    auto rows = parse_telemetry_csv(csv);
    derive_channels(rows);

    double peak = 0.0;
    for (const auto& r : rows) {
        if (!r.brake_on) EXPECT_EQ(r.brake_pressure_bar, 0.0);
        peak = std::max(peak, r.brake_pressure_bar);
    }
    EXPECT_GT(peak, 60.0);                    // hard braking shows up
    EXPECT_LE(peak, ReplayConfig{}.max_brake_bar);
}

TEST(ReplayEndToEnd, ReplayedFileDrivesTheSteeringEcu) {
    const auto path = std::filesystem::temp_directory_path() / "securecan_replay_e2e.csv";
    {
        std::ofstream out(path);
        write_telemetry_csv(*make_demo_scenario(), out, 10.0);
    }
    LoadReport rep;
    const auto source = make_replay_source(path.string(), ReplayConfig{}, &rep);
    std::filesystem::remove(path);
    EXPECT_EQ(rep.rows_used, 141u);

    TimestampUs now = 0;
    Bus bus([&now] { return now; });
    std::vector<Message> frames;
    bus.subscribe([&frames](const Message& m) { frames.push_back(m); });
    SteeringECU ecu(bus, *source);

    now = 9'000'000;  // 9.0 s: mid-corner, steering well to the left
    ecu.tick_once(now);
    ASSERT_EQ(frames.size(), 1u);
    const auto sig = decode_steering(frames[0]);
    ASSERT_TRUE(sig.has_value());
    EXPECT_GT(sig->angle_deg, 40.0);
    EXPECT_LE(sig->angle_deg, 270.0);
}
