#include <securecan/detection/rules/SignalRangeRule.hpp>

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

}  // namespace

SignalRangeRule::SignalRangeRule(SignalRangeConfig config) : config_(config) {}

void SignalRangeRule::reset() {
    speed_ = rpm_ = throttle_ = pressure_ = steering_ = Track{};
}

void SignalRangeRule::check_slew(Track& track, double value, const Message& msg,
                                 double max_up_per_s, double max_down_per_s, const char* rule,
                                 const char* label, const char* unit, std::vector<Alert>& out) {
    const TimestampUs t = msg.timestamp_us;
    if (track.valid && t < track.t_us) return;  // late arrival: ignore, keep the newer state

    if (track.valid) {
        const TimestampUs dt_us = std::max(t - track.t_us, config_.min_dt_us);
        const double dt_s = static_cast<double>(dt_us) * 1e-6;
        const double rate = (value - track.value) / dt_s;  // signed, units per second
        const bool too_fast_up = rate > max_up_per_s;
        const bool too_fast_down = -rate > max_down_per_s;
        if (too_fast_up || too_fast_down) {
            Alert a;
            a.t_us = t;
            a.rule = rule;
            a.severity = Severity::Critical;
            a.id = msg.id;
            a.detail = std::string(label) + (too_fast_up ? " rose " : " fell ") +
                       num(std::fabs(value - track.value)) + " " + unit + " in " +
                       num(static_cast<double>(dt_us) / 1000.0, 2) + " ms (" +
                       num(std::fabs(rate), 0) + " " + unit + "/s, limit " +
                       num(too_fast_up ? max_up_per_s : max_down_per_s, 0) + " " + unit + "/s)";
            out.push_back(std::move(a));
        }
    }
    track.valid = true;
    track.t_us = t;
    track.value = value;
}

void SignalRangeRule::on_message(const Message& msg, std::vector<Alert>& out) {
    const auto emit = [&](const char* rule, Severity sev, std::string detail) {
        Alert a;
        a.t_us = msg.timestamp_us;
        a.rule = rule;
        a.severity = sev;
        a.id = msg.id;
        a.detail = std::move(detail);
        out.push_back(std::move(a));
    };

    switch (msg.id) {
        case can_id::ENGINE_STATUS: {
            const auto s = decode_engine(msg);
            if (!s) {
                if (config_.flag_malformed) {
                    emit("malformed_frame", Severity::Warning,
                         "ENGINE_STATUS failed to decode (dlc " + std::to_string(msg.dlc) +
                             " or an illegal raw value)");
                }
                return;
            }
            check_slew(speed_, s->speed_kph, msg, config_.max_speed_accel_kph_per_s,
                       config_.max_speed_decel_kph_per_s, "speed_slew", "speed", "km/h", out);
            check_slew(rpm_, s->rpm, msg, config_.max_rpm_per_s, config_.max_rpm_per_s,
                       "rpm_slew", "rpm", "rpm", out);
            check_slew(throttle_, s->throttle_pct, msg, config_.max_throttle_pct_per_s,
                       config_.max_throttle_pct_per_s, "throttle_slew", "throttle", "%", out);
            return;
        }
        case can_id::BRAKE_STATUS: {
            const auto s = decode_brake(msg);
            if (!s) {
                if (config_.flag_malformed) {
                    emit("malformed_frame", Severity::Warning,
                         "BRAKE_STATUS failed to decode (dlc " + std::to_string(msg.dlc) +
                             " or an illegal raw value)");
                }
                return;
            }
            check_slew(pressure_, s->pressure_bar, msg, config_.max_brake_bar_per_s,
                       config_.max_brake_bar_per_s, "brake_pressure_slew", "brake pressure", "bar",
                       out);
            return;
        }
        case can_id::STEERING_STATUS: {
            const auto s = decode_steering(msg);
            if (!s) {
                if (config_.flag_malformed) {
                    emit("malformed_frame", Severity::Warning,
                         "STEERING_STATUS failed to decode (dlc " + std::to_string(msg.dlc) +
                             " or an illegal raw value)");
                }
                return;
            }
            check_slew(steering_, s->angle_deg, msg, config_.max_steering_deg_per_s,
                       config_.max_steering_deg_per_s, "steering_slew", "steering", "deg", out);
            return;
        }
        default:
            if (config_.flag_unknown_ids) {
                char id[16];
                std::snprintf(id, sizeof id, "0x%03X", static_cast<unsigned>(msg.id));
                emit("unknown_id", Severity::Warning,
                     std::string("frame ID ") + id + " is not in the signal map");
            }
            return;
    }
}

}  // namespace securecan
