#include <gtest/gtest.h>

#include <limits>
#include <stdexcept>
#include <vector>

#include <securecan/sim/TableSource.hpp>

using namespace securecan;

namespace {

VehicleState row(double t, double speed, int gear = 0, bool brake = false) {
    VehicleState s;
    s.t_s = t;
    s.speed_kph = speed;
    s.rpm = speed * 10.0;
    s.throttle_pct = speed / 4.0;
    s.brake_pressure_bar = speed / 2.0;
    s.steering_deg = -speed;
    s.x_m = speed * 2.0;
    s.y_m = speed * 3.0;
    s.gear = gear;
    s.brake_on = brake;
    return s;
}

}  // namespace

TEST(TableSource, RejectsEmptyDuplicateAndNonFiniteInput) {
    EXPECT_THROW(TableSource(std::vector<VehicleState>{}), std::invalid_argument);
    EXPECT_THROW(TableSource({row(1.0, 0), row(1.0, 5)}), std::invalid_argument);
    EXPECT_THROW(TableSource({row(std::numeric_limits<double>::quiet_NaN(), 0)}),
                 std::invalid_argument);
}

TEST(TableSource, SortsUnsortedInput) {
    const TableSource src({row(2.0, 200), row(0.0, 0), row(1.0, 100)});
    EXPECT_EQ(src.duration_s(), 2.0);
    EXPECT_NEAR(src.at(0.5).speed_kph, 50.0, 1e-9);
    EXPECT_NEAR(src.at(1.5).speed_kph, 150.0, 1e-9);
}

TEST(TableSource, HoldsFirstAndLastRowOutsideTheTable) {
    const TableSource src({row(1.0, 10), row(3.0, 30)});
    const VehicleState before = src.at(-5.0);
    const VehicleState after = src.at(99.0);
    EXPECT_EQ(before.speed_kph, 10.0);
    EXPECT_EQ(after.speed_kph, 30.0);
    EXPECT_EQ(before.t_s, -5.0);  // reports the time that was asked for
    EXPECT_EQ(after.t_s, 99.0);
}

TEST(TableSource, InterpolatesEveryContinuousChannelLinearly) {
    const TableSource src({row(0.0, 0), row(4.0, 100)});
    const VehicleState s = src.at(1.0);  // 25 % of the way
    EXPECT_EQ(s.t_s, 1.0);
    EXPECT_NEAR(s.speed_kph, 25.0, 1e-9);
    EXPECT_NEAR(s.rpm, 250.0, 1e-9);
    EXPECT_NEAR(s.throttle_pct, 6.25, 1e-9);
    EXPECT_NEAR(s.brake_pressure_bar, 12.5, 1e-9);
    EXPECT_NEAR(s.steering_deg, -25.0, 1e-9);
    EXPECT_NEAR(s.x_m, 50.0, 1e-9);
    EXPECT_NEAR(s.y_m, 75.0, 1e-9);
}

TEST(TableSource, HoldsGearAndBrakeFlagFromTheEarlierRow) {
    const TableSource src({row(0.0, 0, 3, false), row(1.0, 100, 4, true)});
    const VehicleState early = src.at(0.01);
    const VehicleState late = src.at(0.99);
    EXPECT_EQ(early.gear, 3);
    EXPECT_EQ(late.gear, 3);  // never blended, never 3.5
    EXPECT_FALSE(early.brake_on);
    EXPECT_FALSE(late.brake_on);

    const VehicleState exact = src.at(1.0);  // reaching the keyframe flips it
    EXPECT_EQ(exact.gear, 4);
    EXPECT_TRUE(exact.brake_on);
}

TEST(TableSource, ExactKeyframeTimesReturnKeyframeValues) {
    const TableSource src({row(0.0, 0), row(1.0, 40), row(2.0, 90)});
    EXPECT_NEAR(src.at(1.0).speed_kph, 40.0, 1e-9);
    EXPECT_NEAR(src.at(2.0).speed_kph, 90.0, 1e-9);
}

TEST(TableSource, DiscreteChannelsSwitchExactlyAtTheKeyframe) {
    const TableSource src({row(0.0, 0, 1, false), row(1.0, 50, 2, true), row(2.0, 90, 3, false)});
    EXPECT_EQ(src.at(0.999).gear, 1);
    EXPECT_FALSE(src.at(0.999).brake_on);
    EXPECT_EQ(src.at(1.0).gear, 2);  // interior keyframe: takes ITS OWN discrete values
    EXPECT_TRUE(src.at(1.0).brake_on);
    EXPECT_EQ(src.at(1.001).gear, 2);
    EXPECT_EQ(src.at(1.999).gear, 2);
    EXPECT_EQ(src.at(2.0).gear, 3);
}

TEST(TableSource, SingleRowIsConstant) {
    const TableSource src({row(5.0, 42)});
    EXPECT_EQ(src.size(), 1u);
    EXPECT_EQ(src.duration_s(), 5.0);
    EXPECT_EQ(src.at(0.0).speed_kph, 42.0);
    EXPECT_EQ(src.at(5.0).speed_kph, 42.0);
    EXPECT_EQ(src.at(10.0).speed_kph, 42.0);
}

TEST(TableSource, InterpolationStaysBetweenNeighbours) {
    const TableSource src({row(0.0, 10), row(1.0, 90), row(2.5, 20)});
    for (int i = 0; i <= 1000; ++i) {
        const double t = i * 0.001;  // 0 .. 1 s: between 10 and 90
        const double v = src.at(t).speed_kph;
        EXPECT_GE(v, 10.0 - 1e-9);
        EXPECT_LE(v, 90.0 + 1e-9);
    }
    for (int i = 0; i <= 1500; ++i) {
        const double t = 1.0 + i * 0.001;  // 1 .. 2.5 s: between 20 and 90
        const double v = src.at(t).speed_kph;
        EXPECT_GE(v, 20.0 - 1e-9);
        EXPECT_LE(v, 90.0 + 1e-9);
    }
}
