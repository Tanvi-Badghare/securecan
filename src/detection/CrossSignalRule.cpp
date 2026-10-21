#include <securecan/detection/rules/CrossSignalRule.hpp>

#include <algorithm>
#include <cmath>
#include <cstdio>
#include <string>

#include <securecan/bus/MessageId.hpp>
#include <securecan/bus/SignalCodec.hpp>

namespace securecan {

namespace {

std::string num(double v, int digits = 1) {
    char buf[48];
    std::snprintf(buf, sizeof buf, "%.*f", digits, v);
    return buf;
}

TimestampUs age(TimestampUs now, TimestampUs then) { return now >= then ? now - then : 0; }

constexpr std::size_t kMaxHistory = 10'000;  // bounds memory under an injection flood

}  // namespace

CrossSignalRule::CrossSignalRule(CrossSignalConfig config)
    : config_(config),
      overlap_(config.overlap_min_duration_us),
      flag_low_(config.flag_min_duration_us),
      flag_high_(config.flag_min_duration_us),
      gear_(config.gear_min_duration_us),
      decel_(config.decel_min_duration_us) {}

void CrossSignalRule::reset() {
    engine_ = EngineState{};
    brake_ = BrakeState{};
    now_us_ = 0;
    speed_history_.clear();
    decel_valid_ = false;
    decel_mps2_ = 0.0;
    overlap_.reset();
    flag_low_.reset();
    flag_high_.reset();
    gear_.reset();
    decel_.reset();
}

void CrossSignalRule::update_deceleration(TimestampUs t_us, double speed_kph) {
    if (!speed_history_.empty() && t_us <= speed_history_.back().t_us) return;
    speed_history_.push_back({t_us, speed_kph});
    if (speed_history_.size() > kMaxHistory) speed_history_.pop_front();

    // Keep exactly one sample at or before (t - window): the reference point.
    const TimestampUs window = config_.decel_window_us;
    while (speed_history_.size() >= 2 && speed_history_[1].t_us + window <= t_us) {
        speed_history_.pop_front();
    }
    const SpeedSample& ref = speed_history_.front();
    if (ref.t_us + window <= t_us) {
        const double dt_s = static_cast<double>(t_us - ref.t_us) * 1e-6;
        decel_mps2_ = (ref.kph - speed_kph) / 3.6 / dt_s;  // positive = slowing down
        decel_valid_ = true;
    } else {
        decel_valid_ = false;
    }
}

void CrossSignalRule::on_message(const Message& msg, std::vector<Alert>& out) {
    if (const auto e = decode_engine(msg)) {
        if (engine_.valid && msg.timestamp_us < engine_.t_us) return;  // late arrival
        engine_ = EngineState{true, msg.timestamp_us, e->rpm, e->throttle_pct, e->speed_kph,
                              static_cast<int>(e->gear)};
        update_deceleration(msg.timestamp_us, e->speed_kph);
    } else if (const auto b = decode_brake(msg)) {
        if (brake_.valid && msg.timestamp_us < brake_.t_us) return;
        brake_ = BrakeState{true, msg.timestamp_us, b->pressure_bar, b->brake_on};
    } else {
        return;  // not a frame this rule understands (the range rule reports those)
    }
    now_us_ = std::max(now_us_, msg.timestamp_us);
    evaluate(msg, out);
}

void CrossSignalRule::evaluate(const Message& msg, std::vector<Alert>& out) {
    const bool engine_ok = engine_.valid && age(now_us_, engine_.t_us) <= config_.max_signal_age_us;
    const bool brake_ok = brake_.valid && age(now_us_, brake_.t_us) <= config_.max_signal_age_us;

    const auto emit = [&](const char* rule, std::string detail) {
        Alert a;
        a.t_us = now_us_;
        a.rule = rule;
        a.severity = Severity::Warning;
        a.id = msg.id;
        a.detail = std::move(detail);
        out.push_back(std::move(a));
    };

    // 1. Both pedals hard on, sustained.
    if (config_.check_throttle_brake_overlap) {
        const bool cond = engine_ok && brake_ok &&
                          engine_.throttle_pct > config_.overlap_throttle_pct &&
                          brake_.pressure_bar > config_.overlap_pressure_bar;
        if (overlap_.update(cond, now_us_)) {
            emit("throttle_brake_overlap",
                 "throttle " + num(engine_.throttle_pct) + " % and brake " +
                     num(brake_.pressure_bar) + " bar together for over " +
                     num(static_cast<double>(config_.overlap_min_duration_us) / 1000.0, 0) + " ms");
        }
    }

    // 2. Brake flag and pressure disagree, sustained.
    if (config_.check_brake_flag_consistency) {
        const bool low = brake_ok && brake_.on && brake_.pressure_bar < config_.flag_on_min_bar;
        const bool high = brake_ok && !brake_.on && brake_.pressure_bar > config_.flag_off_max_bar;
        if (flag_low_.update(low, now_us_)) {
            emit("brake_flag_pressure_mismatch",
                 "brake flag ON but pressure only " + num(brake_.pressure_bar) + " bar");
        }
        if (flag_high_.update(high, now_us_)) {
            emit("brake_flag_pressure_mismatch",
                 "brake flag OFF but pressure " + num(brake_.pressure_bar) + " bar");
        }
    }

    // 3. rpm does not match speed x gear ratio, sustained.
    if (config_.check_speed_rpm_gear) {
        bool cond = false;
        double expected = 0.0;
        if (engine_ok && engine_.gear >= 1 && engine_.gear <= 8 &&
            engine_.speed_kph >= config_.gear_min_speed_kph) {
            const double ratio = config_.rpm_per_kph[static_cast<std::size_t>(engine_.gear)];
            if (ratio > 0.0) {
                expected = ratio * engine_.speed_kph;
                cond = std::fabs(engine_.rpm - expected) / expected > config_.gear_tolerance;
            }
        }
        if (gear_.update(cond, now_us_)) {
            emit("speed_rpm_gear_mismatch",
                 "gear " + std::to_string(engine_.gear) + " at " + num(engine_.speed_kph) +
                     " km/h implies about " + num(expected, 0) + " rpm, frame says " +
                     num(engine_.rpm, 0));
        }
    }

    // 4. Slowing hard with no brake and no throttle, sustained.
    if (config_.check_unexplained_decel) {
        const bool cond = engine_ok && brake_ok && decel_valid_ &&
                          decel_mps2_ > config_.decel_threshold_mps2 && !brake_.on &&
                          engine_.throttle_pct < config_.decel_max_throttle_pct;
        if (decel_.update(cond, now_us_)) {
            emit("unexplained_deceleration",
                 "decelerating at " + num(decel_mps2_) + " m/s^2 with brake flag off and throttle " +
                     num(engine_.throttle_pct) + " %");
        }
    }
}

}  // namespace securecan
