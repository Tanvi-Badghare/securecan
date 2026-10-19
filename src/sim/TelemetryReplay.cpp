#include <securecan/sim/TelemetryReplay.hpp>
#include <cstddef>
#include <vector>
#include <algorithm>
#include <array>
#include <cctype>
#include <cmath>
#include <cstdio>
#include <cstdlib>
#include <fstream>
#include <istream>
#include <ostream>
#include <sstream>
#include <stdexcept>
#include <string>
#include <utility>

#include <securecan/bus/SignalCodec.hpp>
#include <securecan/sim/TableSource.hpp>

namespace securecan {

// ------------------------------------------------------------------ config

void ReplayConfig::validate() const {
    const auto require = [](bool ok, const char* what) {
        if (!ok) throw std::invalid_argument(std::string("ReplayConfig: ") + what);
    };
    require(std::isfinite(wheelbase_m) && wheelbase_m > 0.0, "wheelbase_m must be > 0");
    require(std::isfinite(steering_ratio) && steering_ratio > 0.0, "steering_ratio must be > 0");
    require(std::isfinite(max_steering_deg) && max_steering_deg > 0.0 &&
                max_steering_deg <= codec::kSteeringMax,
            "max_steering_deg must be in (0, 270]");
    require(std::isfinite(min_speed_mps) && min_speed_mps > 0.0, "min_speed_mps must be > 0");
    require(std::isfinite(brake_min_bar) && brake_min_bar >= 0.0, "brake_min_bar must be >= 0");
    require(std::isfinite(brake_bar_per_mps2) && brake_bar_per_mps2 >= 0.0,
            "brake_bar_per_mps2 must be >= 0");
    require(std::isfinite(max_brake_bar) && max_brake_bar > 0.0 &&
                max_brake_bar <= codec::kPressureMax,
            "max_brake_bar must be in (0, 200]");
    require(smoothing_half_window >= 0, "smoothing_half_window must be >= 0");
}

// ------------------------------------------------------------------ parsing

namespace {

constexpr std::array<const char*, 8> kRequired = {"t_s",  "speed_kph", "rpm", "throttle_pct",
                                                  "brake", "gear",     "x_m", "y_m"};

std::string trim(const std::string& s) {
    std::size_t b = 0;
    std::size_t e = s.size();
    while (b < e && std::isspace(static_cast<unsigned char>(s[b]))) ++b;
    while (e > b && std::isspace(static_cast<unsigned char>(s[e - 1]))) --e;
    return s.substr(b, e - b);
}

std::string lower(std::string s) {
    for (char& c : s) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    return s;
}

std::vector<std::string> split_csv(const std::string& line) {
    std::vector<std::string> out;
    std::string field;
    std::stringstream ss(line);
    while (std::getline(ss, field, ',')) out.push_back(trim(field));
    if (!line.empty() && line.back() == ',') out.emplace_back();  // trailing empty field
    return out;
}

enum class Cell { Ok, Empty, NonFinite };

/// Parses one numeric cell. Throws on text that is not a number at all.
Cell parse_number(const std::string& text, double& out, std::size_t line_no,
                  const char* column) {
    if (text.empty()) return Cell::Empty;
    char* end = nullptr;
    out = std::strtod(text.c_str(), &end);
    if (end == text.c_str() || *end != '\0') {
        throw std::runtime_error("telemetry CSV line " + std::to_string(line_no) + ": column '" +
                                 column + "' is not a number: '" + text + "'");
    }
    return std::isfinite(out) ? Cell::Ok : Cell::NonFinite;
}

Cell parse_brake(const std::string& text, bool& out, std::size_t line_no) {
    const std::string t = lower(text);
    if (t.empty()) return Cell::Empty;
    if (t == "true" || t == "yes") { out = true; return Cell::Ok; }
    if (t == "false" || t == "no") { out = false; return Cell::Ok; }
    double v = 0.0;
    const Cell c = parse_number(t, v, line_no, "brake");
    if (c == Cell::Ok) out = v > 0.5;
    return c;
}

}  // namespace

std::vector<VehicleState> parse_telemetry_csv(std::istream& in, LoadReport* report) {
    LoadReport local;
    LoadReport& rep = report ? *report : local;
    rep = LoadReport{};

    std::string line;
    if (!std::getline(in, line)) throw std::runtime_error("telemetry CSV is empty");
    if (line.size() >= 3 && static_cast<unsigned char>(line[0]) == 0xEF &&
        static_cast<unsigned char>(line[1]) == 0xBB && static_cast<unsigned char>(line[2]) == 0xBF) {
        line.erase(0, 3);  // UTF-8 byte-order mark written by some Windows tools
    }

    // Map required column name -> index in the file.
    std::array<std::size_t, kRequired.size()> col{};
    {
        const auto names = split_csv(line);
        for (std::size_t k = 0; k < kRequired.size(); ++k) {
            const auto it = std::find_if(names.begin(), names.end(), [&](const std::string& n) {
                return lower(n) == kRequired[k];
            });
            if (it == names.end()) {
                throw std::runtime_error(std::string("telemetry CSV is missing required column '") +
                                         kRequired[k] + "'");
            }
            col[k] = static_cast<std::size_t>(it - names.begin());
        }
    }
    const std::size_t needed = *std::max_element(col.begin(), col.end()) + 1;

    std::vector<VehicleState> rows;
    double t0 = 0.0;
    double last_t = 0.0;
    std::size_t line_no = 1;

    const auto clamp_count = [&rep](double v, double lo, double hi) {
        const double c = std::clamp(v, lo, hi);
        if (c != v) ++rep.values_clamped;
        return c;
    };

    while (std::getline(in, line)) {
        ++line_no;
        if (trim(line).empty()) continue;
        ++rep.rows_read;

        const auto f = split_csv(line);
        if (f.size() < needed) {
            throw std::runtime_error("telemetry CSV line " + std::to_string(line_no) +
                                     ": expected at least " + std::to_string(needed) +
                                     " fields, found " + std::to_string(f.size()));
        }

        double v[8] = {};
        bool brake = false;
        bool bad = false;
        for (std::size_t k = 0; k < kRequired.size(); ++k) {
            // Evaluate every column even after a bad one, so unparsable text
            // anywhere in the row is reported rather than hidden.
            const Cell cell = (k == 4) ? parse_brake(f[col[k]], brake, line_no)
                                       : parse_number(f[col[k]], v[k], line_no, kRequired[k]);
            if (cell != Cell::Ok) bad = true;
        }
        if (bad) {
            ++rep.rows_dropped_invalid;
            continue;
        }

        if (rows.empty()) t0 = v[0];
        const double t = v[0] - t0;
        if (!rows.empty() && t <= last_t) {
            ++rep.rows_dropped_non_monotonic;
            continue;
        }

        VehicleState s;
        s.t_s = t;
        s.speed_kph = clamp_count(v[1], 0.0, codec::kSpeedMax);
        s.rpm = clamp_count(v[2], 0.0, codec::kRpmMax);
        s.throttle_pct = clamp_count(v[3], 0.0, codec::kThrottleMax);
        s.brake_on = brake;
        s.gear = static_cast<int>(clamp_count(std::round(v[5]), 0.0, codec::kGearMax));
        s.x_m = v[6];
        s.y_m = v[7];
        rows.push_back(s);
        last_t = t;
    }

    rep.rows_used = rows.size();
    rep.duration_s = rows.empty() ? 0.0 : rows.back().t_s;
    if (rows.size() < 3) {
        throw std::runtime_error("telemetry CSV has only " + std::to_string(rows.size()) +
                                 " usable rows (need at least 3)");
    }
    return rows;
}

// --------------------------------------------------------------- derivation

namespace {

std::vector<double> moving_average(const std::vector<double>& in, int half) {
    if (half <= 0) return in;
    const std::size_t n = in.size();
    std::vector<double> out(n);
    for (std::size_t i = 0; i < n; ++i) {
        const std::size_t lo = i >= static_cast<std::size_t>(half) ? i - static_cast<std::size_t>(half) : 0;
        const std::size_t hi = std::min(n - 1, i + static_cast<std::size_t>(half));
        double sum = 0.0;
        for (std::size_t j = lo; j <= hi; ++j) sum += in[j];
        out[i] = sum / static_cast<double>(hi - lo + 1);
    }
    return out;
}

double wrap_pi(double a) {
    constexpr double kPi = 3.14159265358979323846;
    while (a > kPi) a -= 2.0 * kPi;
    while (a < -kPi) a += 2.0 * kPi;
    return a;
}

}  // namespace

void derive_channels(std::vector<VehicleState>& r, const ReplayConfig& cfg) {
    cfg.validate();
    const std::size_t n = r.size();
    if (n < 2) return;
    for (std::size_t i = 1; i < n; ++i) {
        if (!(r[i].t_s > r[i - 1].t_s)) {
            throw std::invalid_argument("derive_channels: t_s must be strictly increasing");
        }
    }
    constexpr double kPi = 3.14159265358979323846;

    // Neighbour indices: central differences inside, one-sided at the ends.
    const auto prev = [](std::size_t i) { return i == 0 ? std::size_t{0} : i - 1; };
    const auto next = [n](std::size_t i) { return i + 1 < n ? i + 1 : n - 1; };

    // 1. Smooth the (noisy) position.
    std::vector<double> x(n), y(n);
    for (std::size_t i = 0; i < n; ++i) {
        x[i] = r[i].x_m;
        y[i] = r[i].y_m;
    }
    const auto sx = moving_average(x, cfg.smoothing_half_window);
    const auto sy = moving_average(y, cfg.smoothing_half_window);

    // 2. Heading. When the car barely moves the direction is meaningless, so
    //    hold the last good heading (and back-fill the start).
    std::vector<double> heading(n, 0.0);
    std::vector<bool> valid(n, false);
    for (std::size_t i = 0; i < n; ++i) {
        const double dx = sx[next(i)] - sx[prev(i)];
        const double dy = sy[next(i)] - sy[prev(i)];
        if (std::hypot(dx, dy) > 0.05) {
            heading[i] = std::atan2(dy, dx);
            valid[i] = true;
        }
    }
    std::size_t first_valid = n;
    for (std::size_t i = 0; i < n; ++i) {
        if (valid[i]) { first_valid = i; break; }
    }
    if (first_valid < n) {
        for (std::size_t i = 0; i < first_valid; ++i) heading[i] = heading[first_valid];
        for (std::size_t i = first_valid + 1; i < n; ++i) {
            if (!valid[i]) heading[i] = heading[i - 1];
        }
    }

    // 3. Yaw rate -> curvature -> road-wheel angle -> steering wheel.
    std::vector<double> steer(n, 0.0);
    for (std::size_t i = 0; i < n; ++i) {
        const std::size_t a = prev(i);
        const std::size_t b = next(i);
        const double dt = r[b].t_s - r[a].t_s;
        const double yaw = dt > 0.0 ? wrap_pi(heading[b] - heading[a]) / dt : 0.0;  // rad/s
        const double v = std::max(r[i].speed_kph / 3.6, cfg.min_speed_mps);
        const double road_rad = std::atan(cfg.wheelbase_m * yaw / v);
        steer[i] = road_rad * cfg.steering_ratio * 180.0 / kPi;
    }
    steer = moving_average(steer, cfg.smoothing_half_window);

    // 4. Assign, plus brake pressure from deceleration.
    for (std::size_t i = 0; i < n; ++i) {
        r[i].steering_deg = std::clamp(steer[i], -cfg.max_steering_deg, cfg.max_steering_deg);

        const std::size_t a = prev(i);
        const std::size_t b = next(i);
        const double dt = r[b].t_s - r[a].t_s;
        const double accel = dt > 0.0 ? (r[b].speed_kph - r[a].speed_kph) / 3.6 / dt : 0.0;
        r[i].brake_pressure_bar =
            r[i].brake_on ? std::clamp(cfg.brake_min_bar + cfg.brake_bar_per_mps2 * std::max(-accel, 0.0),
                                       0.0, cfg.max_brake_bar)
                          : 0.0;
    }
}

// --------------------------------------------------------------- file level

std::vector<VehicleState> load_telemetry_csv(const std::string& path, const ReplayConfig& cfg,
                                             LoadReport* report) {
    std::ifstream in(path);
    if (!in) throw std::runtime_error("cannot open telemetry CSV: " + path);
    auto rows = parse_telemetry_csv(in, report);
    derive_channels(rows, cfg);
    return rows;
}

std::unique_ptr<StateSource> make_replay_source(const std::string& path, const ReplayConfig& cfg,
                                                LoadReport* report) {
    return std::make_unique<TableSource>(load_telemetry_csv(path, cfg, report));
}

void write_telemetry_csv(const StateSource& src, std::ostream& out, double sample_hz) {
    if (!(sample_hz > 0.0) || !std::isfinite(sample_hz)) {
        throw std::invalid_argument("write_telemetry_csv: sample_hz must be > 0");
    }
    out << "t_s,speed_kph,rpm,throttle_pct,brake,gear,x_m,y_m\n";
    const double dt = 1.0 / sample_hz;
    const auto steps = static_cast<long>(std::floor(src.duration_s() / dt + 1e-9));
    char buf[160];
    for (long i = 0; i <= steps; ++i) {
        const VehicleState s = src.at(static_cast<double>(i) * dt);
        std::snprintf(buf, sizeof buf, "%.3f,%.2f,%.0f,%.1f,%d,%d,%.2f,%.2f\n", s.t_s, s.speed_kph,
                      s.rpm, s.throttle_pct, s.brake_on ? 1 : 0, s.gear, s.x_m, s.y_m);
        out << buf;
    }
}

}  // namespace securecan
