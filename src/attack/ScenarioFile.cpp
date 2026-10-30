#include <securecan/attack/ScenarioFile.hpp>

#include <algorithm>
#include <cmath>
#include <cstdio>
#include <fstream>
#include <functional>
#include <initializer_list>
#include <memory>
#include <set>
#include <sstream>

#include <securecan/attack/Flood.hpp>
#include <securecan/attack/Injection.hpp>
#include <securecan/attack/Replay.hpp>
#include <securecan/bus/SignalCodec.hpp>
#include <securecan/util/Json.hpp>

namespace securecan {

namespace {

using json::Value;

[[noreturn]] void fail(const std::string& path, const std::string& message) {
    throw ScenarioError((path.empty() ? std::string("scenario") : path) + ": " + message);
}

std::string join(const std::string& path, const std::string& key) {
    return path.empty() ? key : path + "." + key;
}

/// A JSON object that only admits the keys listed up front.
class Obj {
public:
    Obj(const Value& v, std::string path, std::initializer_list<const char*> allowed)
        : v_(v), path_(std::move(path)) {
        if (!v.is_object()) fail(path_, "must be an object");
        for (const std::string& k : v.keys) {
            const bool ok = std::any_of(allowed.begin(), allowed.end(), [&](const char* a) { return k == a; });
            if (!ok) {
                std::string list;
                for (const char* a : allowed) list += (list.empty() ? "" : ", ") + std::string(a);
                fail(join(path_, k), "unknown key (allowed: " + list + ")");
            }
        }
    }

    [[nodiscard]] const std::string& path() const { return path_; }
    [[nodiscard]] const Value* get(const char* key) const { return v_.find(key); }
    [[nodiscard]] std::string where(const char* key) const { return join(path_, key); }

    std::string req_string(const char* key) const {
        const Value* x = get(key);
        if (!x) fail(path_, std::string("missing required key '") + key + "'");
        if (!x->is_string()) fail(where(key), "must be a string");
        return x->string;
    }
    std::string opt_string(const char* key, std::string def) const {
        const Value* x = get(key);
        if (!x) return def;
        if (!x->is_string()) fail(where(key), "must be a string");
        return x->string;
    }
    bool opt_bool(const char* key, bool def) const {
        const Value* x = get(key);
        if (!x) return def;
        if (!x->is_bool()) fail(where(key), "must be true or false");
        return x->boolean;
    }
    double number(const Value& x, const std::string& at, double lo, double hi) const {
        if (!x.is_number()) fail(at, "must be a number");
        if (x.number < lo || x.number > hi) {
            char buf[96];
            std::snprintf(buf, sizeof buf, "%g is out of range [%g, %g]", x.number, lo, hi);
            fail(at, buf);
        }
        return x.number;
    }
    double req_number(const char* key, double lo, double hi) const {
        const Value* x = get(key);
        if (!x) fail(path_, std::string("missing required key '") + key + "'");
        return number(*x, where(key), lo, hi);
    }
    double opt_number(const char* key, double def, double lo, double hi) const {
        const Value* x = get(key);
        return x ? number(*x, where(key), lo, hi) : def;
    }
    long opt_int(const char* key, long def, long lo, long hi) const {
        const Value* x = get(key);
        if (!x) return def;
        const double d = number(*x, where(key), static_cast<double>(lo), static_cast<double>(hi));
        if (d != std::floor(d)) fail(where(key), "must be a whole number");
        return static_cast<long>(d);
    }

private:
    const Value& v_;
    std::string path_;
};

TimestampUs to_us(double seconds) { return static_cast<TimestampUs>(std::llround(seconds * 1e6)); }

constexpr double kMaxSeconds = 86'400.0;

/// [a, b] pair of seconds with a < b.
std::pair<double, double> time_pair(const Obj& o, const char* key, bool required) {
    const Value* x = o.get(key);
    if (!x) {
        if (required) fail(o.path(), std::string("missing required key '") + key + "'");
        return {0.0, 0.0};
    }
    const std::string at = o.where(key);
    if (!x->is_array() || x->array.size() != 2) fail(at, "must be [start, end] in seconds");
    const double a = o.number(x->array[0], at + "[0]", 0.0, kMaxSeconds);
    const double b = o.number(x->array[1], at + "[1]", 0.0, kMaxSeconds);
    if (!(a < b)) fail(at, "start must be before end");
    return {a, b};
}

std::optional<std::uint32_t> id_from_name(const std::string& name) {
    if (name == "ENGINE_STATUS") return can_id::ENGINE_STATUS;
    if (name == "BRAKE_STATUS") return can_id::BRAKE_STATUS;
    if (name == "STEERING_STATUS") return can_id::STEERING_STATUS;
    return std::nullopt;
}

/// A CAN ID given as a known name, a number, or a "0x.." string.
std::uint32_t read_id(const Obj& o, const char* key, bool required, std::uint32_t def) {
    const Value* x = o.get(key);
    if (!x) {
        if (required) fail(o.path(), std::string("missing required key '") + key + "'");
        return def;
    }
    const std::string at = o.where(key);
    if (x->is_number()) {
        if (x->number != std::floor(x->number) || x->number < 0 || x->number > kMaxStandardId) {
            fail(at, "must be a whole number from 0 to 2047 (0x7FF)");
        }
        return static_cast<std::uint32_t>(x->number);
    }
    if (!x->is_string()) fail(at, "must be a signal name, a number or a \"0x..\" string");
    if (const auto named = id_from_name(x->string)) return *named;
    char* end = nullptr;
    const unsigned long v = std::strtoul(x->string.c_str(), &end, 0);
    if (x->string.empty() || *end != '\0' || v > kMaxStandardId) {
        fail(at, "unknown signal name or invalid ID '" + x->string +
                     "' (names: ENGINE_STATUS, BRAKE_STATUS, STEERING_STATUS; numbers: 0 to 0x7FF)");
    }
    return static_cast<std::uint32_t>(v);
}

// ------------------------------------------------------------------- frames

struct FrameSpec {
    std::function<Message(TimestampUs)> make;
    std::uint32_t id = 0;
};

std::vector<std::uint8_t> parse_hex_bytes(const std::string& text, const std::string& at) {
    std::vector<std::uint8_t> out;
    int high = -1;
    for (const char c : text) {
        if (c == ' ' || c == '\t') continue;
        int v = 0;
        if (c >= '0' && c <= '9') v = c - '0';
        else if (c >= 'a' && c <= 'f') v = c - 'a' + 10;
        else if (c >= 'A' && c <= 'F') v = c - 'A' + 10;
        else fail(at, std::string("invalid hex digit '") + c + "'");
        if (high < 0) {
            high = v;
        } else {
            out.push_back(static_cast<std::uint8_t>(high * 16 + v));
            high = -1;
        }
    }
    if (high >= 0) fail(at, "odd number of hex digits");
    if (out.size() > kMaxDlc) fail(at, "at most 8 bytes");
    return out;
}

FrameSpec parse_frame(const Value& v, const std::string& path) {
    if (!v.is_object()) fail(path, "must be an object");
    FrameSpec spec;

    if (v.find("raw")) {
        const Obj top(v, path, {"raw"});
        const Obj raw(*top.get("raw"), top.where("raw"), {"id", "data"});
        Message m;
        m.id = read_id(raw, "id", true, 0);
        const auto bytes = parse_hex_bytes(raw.req_string("data"), raw.where("data"));
        m.dlc = static_cast<std::uint8_t>(bytes.size());
        for (std::size_t i = 0; i < bytes.size(); ++i) m.data[i] = bytes[i];
        spec.id = m.id;
        spec.make = [m](TimestampUs) { return m; };
        return spec;
    }

    const std::string signal = Obj(v, path, {"signal", "rpm", "throttle_pct", "speed_kph", "gear",
                                             "pressure_bar", "brake_on", "angle_deg"})
                                   .req_string("signal");
    if (signal == "ENGINE_STATUS") {
        const Obj o(v, path, {"signal", "rpm", "throttle_pct", "speed_kph", "gear"});
        EngineSignals s;
        s.rpm = o.opt_number("rpm", 0.0, 0.0, codec::kRpmMax);
        s.throttle_pct = o.opt_number("throttle_pct", 0.0, 0.0, codec::kThrottleMax);
        s.speed_kph = o.opt_number("speed_kph", 0.0, 0.0, codec::kSpeedMax);
        s.gear = static_cast<std::uint8_t>(o.opt_int("gear", 0, 0, codec::kGearMax));
        const Message m = encode(s);
        spec.id = m.id;
        spec.make = [m](TimestampUs) { return m; };
    } else if (signal == "BRAKE_STATUS") {
        const Obj o(v, path, {"signal", "pressure_bar", "brake_on"});
        BrakeSignals s;
        s.pressure_bar = o.opt_number("pressure_bar", 0.0, 0.0, codec::kPressureMax);
        s.brake_on = o.opt_bool("brake_on", false);
        const Message m = encode(s);
        spec.id = m.id;
        spec.make = [m](TimestampUs) { return m; };
    } else if (signal == "STEERING_STATUS") {
        const Obj o(v, path, {"signal", "angle_deg"});
        SteeringSignals s;
        s.angle_deg = o.opt_number("angle_deg", 0.0, -codec::kSteeringMax, codec::kSteeringMax);
        const Message m = encode(s);
        spec.id = m.id;
        spec.make = [m](TimestampUs) { return m; };
    } else {
        fail(join(path, "signal"), "unknown signal '" + signal +
                                       "' (ENGINE_STATUS, BRAKE_STATUS, STEERING_STATUS, or use \"raw\")");
    }
    return spec;
}

// ------------------------------------------------------------------ attacks

using AttackFactory = std::function<std::unique_ptr<Attack>(const AttackContext&)>;

struct ParsedAttack {
    AttackFactory make;
    TimestampUs start_us = 0;
    TimestampUs end_us = 0;
    bool needs_sniffing = false;
};

ParsedAttack parse_injection(const Value& v, const std::string& path) {
    const Obj o(v, path, {"type", "name", "start_s", "end_s", "period_ms", "frame", "auth",
                          "stolen_key_from", "counter_lead", "seed"});
    InjectionConfig cfg;
    cfg.name = o.opt_string("name", "injection");
    const double start = o.req_number("start_s", 0.0, kMaxSeconds);
    const double end = o.req_number("end_s", 0.0, kMaxSeconds);
    if (!(start < end)) fail(o.path(), "start_s must be before end_s");
    cfg.start_us = to_us(start);
    cfg.end_us = to_us(end);
    cfg.period_us = to_us(o.opt_number("period_ms", 10.0, 1.0, 60'000.0) / 1000.0);
    cfg.counter_lead = static_cast<std::uint32_t>(o.opt_int("counter_lead", 2, 0, 1'000'000));
    cfg.seed = static_cast<std::uint64_t>(o.opt_int("seed", 1, 0, 1'000'000'000));

    const Value* frame = o.get("frame");
    if (!frame) fail(o.path(), "missing required key 'frame'");
    const FrameSpec fs = parse_frame(*frame, o.where("frame"));
    cfg.make_frame = fs.make;

    const std::string auth = o.opt_string("auth", "none");
    std::optional<std::uint32_t> stolen_from;
    if (auth == "none") {
        cfg.auth = AuthMode::None;
    } else if (auth == "blind_mac") {
        cfg.auth = AuthMode::BogusMac;
    } else if (auth == "stolen_key") {
        stolen_from = read_id(o, "stolen_key_from", true, 0);
    } else {
        fail(o.where("auth"), "must be \"none\", \"blind_mac\" or \"stolen_key\"");
    }
    if (auth != "stolen_key" && o.get("stolen_key_from")) {
        fail(o.where("stolen_key_from"), "only valid with \"auth\": \"stolen_key\"");
    }

    ParsedAttack out;
    out.start_us = cfg.start_us;
    out.end_us = cfg.end_us;
    out.needs_sniffing = auth != "none";
    const std::uint32_t forged_id = fs.id;
    const std::string where_key = o.where("stolen_key_from");
    out.make = [cfg, stolen_from, forged_id, where_key](const AttackContext& ctx) {
        InjectionConfig c = cfg;
        if (stolen_from) {
            const auto key = ctx.keys->key_for(*stolen_from);
            if (!key) fail(where_key, "the scenario's key set has no key for that ID");
            // The thief owns exactly this one key and tries it on the forged frame's ID.
            c.signer = std::make_shared<Authenticator>(std::make_shared<SharedKeyProvider>(
                *key, std::vector<std::uint32_t>{forged_id}));
            c.auth = AuthMode::Signed;
        }
        return std::make_unique<Injection>(c);
    };
    return out;
}

ParsedAttack parse_replay(const Value& v, const std::string& path) {
    const Obj o(v, path, {"type", "name", "id", "record_s", "replay_start_s"});
    ReplayAttackConfig cfg;
    cfg.name = o.opt_string("name", "replay");
    cfg.id = read_id(o, "id", true, 0);
    const auto rec = time_pair(o, "record_s", true);
    cfg.record_start_us = to_us(rec.first);
    cfg.record_end_us = to_us(rec.second);
    const double replay_start = o.req_number("replay_start_s", 0.0, kMaxSeconds);
    if (replay_start < rec.second) fail(o.where("replay_start_s"), "must not be before the recording ends");
    cfg.replay_start_us = to_us(replay_start);

    ParsedAttack out;
    out.start_us = cfg.replay_start_us;
    out.end_us = cfg.replay_start_us + (cfg.record_end_us - cfg.record_start_us);
    out.needs_sniffing = true;
    out.make = [cfg](const AttackContext&) { return std::make_unique<ReplayAttack>(cfg); };
    return out;
}

ParsedAttack parse_flood(const Value& v, const std::string& path) {
    const Obj o(v, path, {"type", "name", "start_s", "end_s", "id", "frames_per_step"});
    FloodConfig cfg;
    cfg.name = o.opt_string("name", "flood");
    const double start = o.req_number("start_s", 0.0, kMaxSeconds);
    const double end = o.req_number("end_s", 0.0, kMaxSeconds);
    if (!(start < end)) fail(o.path(), "start_s must be before end_s");
    cfg.start_us = to_us(start);
    cfg.end_us = to_us(end);
    cfg.id = read_id(o, "id", false, 0);
    cfg.frames_per_step = static_cast<unsigned>(o.opt_int("frames_per_step", 100, 1, 10'000));

    ParsedAttack out;
    out.start_us = cfg.start_us;
    out.end_us = cfg.end_us;
    out.make = [cfg](const AttackContext&) { return std::make_unique<Flood>(cfg); };
    return out;
}

}  // namespace

// --------------------------------------------------------------------- main

ScenarioSpec parse_scenario(std::string_view json_text) {
    const Value root = json::parse(json_text);
    const Obj top(root, "", {"schema", "name", "description", "defence", "attack_window_s", "sniff",
                             "attacks", "insider_lie"});

    if (const Value* schema = top.get("schema")) {
        if (!schema->is_number() || schema->number != 1.0) fail("schema", "only schema 1 is supported");
    }

    ScenarioSpec spec;
    Scenario& sc = spec.scenario;
    sc.name = top.req_string("name");
    if (sc.name.empty()) fail("name", "must not be empty");
    sc.description = top.opt_string("description", "");

    if (const Value* d = top.get("defence")) {
        const Obj dobj(*d, "defence", {"label", "authenticate", "per_id_keys", "detector"});
        DefenceConfig def;
        def.label = dobj.opt_string("label", "file");
        def.authenticate = dobj.opt_bool("authenticate", false);
        def.per_id_keys = dobj.opt_bool("per_id_keys", true);
        def.detector = dobj.opt_bool("detector", false);
        spec.defence = def;
    }

    std::vector<ParsedAttack> attacks;
    if (const Value* list = top.get("attacks")) {
        if (!list->is_array()) fail("attacks", "must be an array");
        for (std::size_t i = 0; i < list->array.size(); ++i) {
            const std::string path = "attacks[" + std::to_string(i) + "]";
            const Value& item = list->array[i];
            if (!item.is_object()) fail(path, "must be an object");
            const Value* type = item.find("type");
            if (!type || !type->is_string()) fail(path, "missing string key 'type' (injection, replay or flood)");
            if (type->string == "injection") attacks.push_back(parse_injection(item, path));
            else if (type->string == "replay") attacks.push_back(parse_replay(item, path));
            else if (type->string == "flood") attacks.push_back(parse_flood(item, path));
            else fail(path + ".type", "unknown attack type '" + type->string + "' (injection, replay or flood)");
        }
    }

    // Insider lie: the engine ECU itself reports a scaled speed, ramped in and out.
    bool has_insider = false;
    double insider_start = 0.0;
    double insider_end = 0.0;
    if (const Value* lie = top.get("insider_lie")) {
        const Obj o(*lie, "insider_lie", {"speed_scale", "start_s", "full_s", "release_s", "end_s"});
        const double scale = o.req_number("speed_scale", 0.0, 2.0);
        const double start = o.req_number("start_s", 0.0, kMaxSeconds);
        const double full = o.req_number("full_s", 0.0, kMaxSeconds);
        const double release = o.req_number("release_s", 0.0, kMaxSeconds);
        const double end = o.req_number("end_s", 0.0, kMaxSeconds);
        if (!(start < full && full <= release && release < end)) {
            fail("insider_lie", "need start_s < full_s <= release_s < end_s");
        }
        has_insider = true;
        insider_start = start;
        insider_end = end;
        sc.engine_lie = [=](const VehicleState& in) {
            const double t = in.t_s;
            double f = 1.0;  // fraction of the lie applied
            if (t >= start && t <= end) {
                if (t < full) f = 1.0 - (1.0 - scale) * (t - start) / (full - start);
                else if (t < release) f = scale;
                else f = 1.0 - (1.0 - scale) * (end - t) / (end - release);
            }
            VehicleState out = in;
            out.speed_kph *= f;
            return out;
        };
    }

    // Window used for the "how wrong was the consumer" metrics.
    if (!attacks.empty()) {
        TimestampUs lo = attacks.front().start_us;
        TimestampUs hi = attacks.front().end_us;
        for (const ParsedAttack& a : attacks) {
            lo = std::min(lo, a.start_us);
            hi = std::max(hi, a.end_us);
        }
        sc.attack_start_us = lo;
        sc.attack_end_us = hi;
    }
    if (has_insider) {
        sc.attack_start_us = attacks.empty() ? to_us(insider_start) : std::min(sc.attack_start_us, to_us(insider_start));
        sc.attack_end_us = attacks.empty() ? to_us(insider_end) : std::max(sc.attack_end_us, to_us(insider_end));
    }
    if (top.get("attack_window_s")) {
        const auto win = time_pair(top, "attack_window_s", true);
        sc.attack_start_us = to_us(win.first);
        sc.attack_end_us = to_us(win.second);
    }

    bool sniff = std::any_of(attacks.begin(), attacks.end(), [](const ParsedAttack& a) { return a.needs_sniffing; });
    sniff = top.opt_bool("sniff", sniff);
    sc.sniffs = sniff;

    if (!attacks.empty()) {
        std::vector<AttackFactory> factories;
        for (ParsedAttack& a : attacks) factories.push_back(std::move(a.make));
        sc.make_attacks = [factories](const AttackContext& ctx) {
            std::vector<std::unique_ptr<Attack>> out;
            for (const AttackFactory& f : factories) out.push_back(f(ctx));
            return out;
        };
    }
    return spec;
}

ScenarioSpec load_scenario_file(const std::string& path) {
    std::ifstream in(path, std::ios::binary);
    if (!in) throw std::runtime_error("cannot open scenario file: " + path);
    std::ostringstream text;
    text << in.rdbuf();
    try {
        return parse_scenario(text.str());
    } catch (const ScenarioError& e) {
        throw ScenarioError(path + ": " + e.what());
    } catch (const json::ParseError& e) {
        throw ScenarioError(path + ": " + e.what());  // keeps the line and column in the text
    }
}

}  // namespace securecan
