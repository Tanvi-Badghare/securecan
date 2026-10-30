#include <securecan/attack/Scenario.hpp>

#include <cmath>
#include <cstdio>
#include <limits>
#include <ostream>
#include <sstream>
#include <utility>

#include <securecan/attack/Flood.hpp>
#include <securecan/attack/Injection.hpp>
#include <securecan/attack/Replay.hpp>
#include <securecan/bus/SignalCodec.hpp>
#include <securecan/detection/Detector.hpp>
#include <securecan/detection/rules/CrossSignalRule.hpp>
#include <securecan/detection/rules/SignalRangeRule.hpp>
#include <securecan/ecu/BrakeECU.hpp>
#include <securecan/ecu/EngineECU.hpp>
#include <securecan/ecu/SteeringECU.hpp>
#include <securecan/security/SecureReceiver.hpp>
#include <securecan/sim/BusLoadModel.hpp>
#include <securecan/sim/DemoScenario.hpp>

namespace securecan {

namespace {

constexpr TimestampUs kStep = 10'000;
constexpr TimestampUs kSecond = 1'000'000;

/// Shows the engine ECU a doctored view of the vehicle (the insider lie).
class DistortedSource final : public StateSource {
public:
    DistortedSource(const StateSource& base, std::function<VehicleState(const VehicleState&)> fn)
        : base_(base), fn_(std::move(fn)) {}
    [[nodiscard]] VehicleState at(double t_s) const override { return fn_(base_.at(t_s)); }
    [[nodiscard]] double duration_s() const override { return base_.duration_s(); }

private:
    const StateSource& base_;
    std::function<VehicleState(const VehicleState&)> fn_;
};

CrossSignalConfig demo_cross_config() {
    CrossSignalConfig cfg;
    for (int g = 1; g <= 8; ++g) cfg.rpm_per_kph[static_cast<std::size_t>(g)] = demo_rpm_per_kph(g);
    return cfg;
}

}  // namespace

RunMetrics run_scenario(const StateSource& source, const Scenario& sc, const DefenceConfig& def,
                        std::uint64_t seed, RunTrace* trace) {
    RunMetrics r;
    r.scenario = sc.name;
    r.defence = def.label;

    TimestampUs now = 0;
    Bus bus([&now] { return now; });
    BusLoadModel load;

    // ---- keys: ground truth, then per-ECU views of it
    const std::vector<std::uint32_t> ids{can_id::BRAKE_STATUS, can_id::ENGINE_STATUS,
                                         can_id::STEERING_STATUS};
    const Key master = key_from_seed(seed);
    std::shared_ptr<const KeyProvider> keys;
    if (def.per_id_keys) {
        keys = std::make_shared<PerIdKeyProvider>(master, ids);
    } else {
        keys = std::make_shared<SharedKeyProvider>(derive_key(master, 0), ids);
    }

    // ---- ground-truth tap on the bus
    bus.subscribe([&r, trace](const Message& m) {
        if (trace) trace->frames.push_back(m);
        if (m.sender == node::ATTACKER) {
            ++r.attack_on_bus;
        } else {
            ++r.legit_on_bus;
        }
    });

    // ---- the consumer: believes whatever it accepts
    bool have_speed = false;
    bool have_pressure = false;
    double believed_speed = 0.0;
    double believed_pressure = 0.0;
    const auto on_accept = [&](const Message& m) {
        const auto engine = decode_engine(m);
        const auto brake = decode_brake(m);
        const auto steering = decode_steering(m);
        if (!engine && !brake && !steering) return;  // a frame the consumer cannot use is ignored
        if (m.sender == node::ATTACKER) {
            ++r.attack_accepted;
        } else {
            ++r.legit_accepted;
        }
        if (engine) {
            believed_speed = engine->speed_kph;
            have_speed = true;
        } else if (brake) {
            believed_pressure = brake->pressure_bar;
            have_pressure = true;
        }
    };

    std::shared_ptr<Authenticator> verifier;
    std::unique_ptr<SecureReceiver> receiver;
    if (def.authenticate) {
        verifier = std::make_shared<Authenticator>(keys);
        receiver = std::make_unique<SecureReceiver>(bus, verifier);
        receiver->set_accepted_sink(on_accept);
        receiver->set_decision_observer([&r](const Decision& d) {
            if (d.verdict == Verdict::Accepted) return;
            if (d.true_sender == node::ATTACKER) {
                ++r.attack_verdicts[static_cast<std::size_t>(d.verdict)];
            } else {
                ++r.legit_rejected;  // a genuine frame was refused: a false reject
            }
        });
    } else {
        bus.subscribe(on_accept);  // no verification: everything that decodes is believed
    }

    // ---- detector (a passive listener on the raw bus)
    std::unique_ptr<Detector> detector;
    if (def.detector) {
        detector = std::make_unique<Detector>(bus);
        detector->add_rule(std::make_unique<SignalRangeRule>());
        detector->add_rule(std::make_unique<CrossSignalRule>(demo_cross_config()));
    }

    // ---- transmit path shared by ECUs and the attacker: count, then contend for the bus
    const auto transmit = [&r, &load](Message m) {
        if (m.sender == node::ATTACKER) {
            ++r.attack_offered;
        } else {
            ++r.legit_offered;
        }
        load.offer(std::move(m));
    };

    // ---- ECUs
    const DistortedSource engine_view(source, sc.engine_lie ? sc.engine_lie
                                                            : [](const VehicleState& s) { return s; });
    EngineECU engine(bus, sc.engine_lie ? static_cast<const StateSource&>(engine_view) : source);
    BrakeECU brake(bus, source);
    SteeringECU steering(bus, source);
    const auto sign_only = [&](std::uint32_t id) {
        return std::make_shared<Authenticator>(
            std::make_shared<RestrictedKeyProvider>(keys, std::vector<std::uint32_t>{id}));
    };
    if (def.authenticate) {
        engine.set_signer(sign_only(can_id::ENGINE_STATUS));
        brake.set_signer(sign_only(can_id::BRAKE_STATUS));
        steering.set_signer(sign_only(can_id::STEERING_STATUS));
    }
    engine.set_transmitter(transmit);
    brake.set_transmitter(transmit);
    steering.set_transmitter(transmit);

    // ---- attacker
    AttackerNode attacker(bus);
    attacker.set_transmitter(transmit);
    if (sc.sniffs) attacker.start_sniffing();
    std::vector<std::unique_ptr<Attack>> attacks;
    if (sc.make_attacks) attacks = sc.make_attacks(AttackContext{keys, seed});

    // ---- run
    double speed_err_sum = 0.0;
    std::uint64_t speed_err_n = 0;
    const auto end = static_cast<TimestampUs>(source.duration_s() * 1e6);
    for (TimestampUs t = 0; t <= end; t += kStep) {
        now = t;
        engine.tick_once(t);
        brake.tick_once(t);
        steering.tick_once(t);
        for (auto& a : attacks) a->tick(t, attacker);
        load.flush(bus);

        const bool in_window = sc.has_attack() && t >= sc.attack_start_us && t < sc.attack_end_us;
        if (trace) {
            const VehicleState truth = source.at(static_cast<double>(t) * 1e-6);
            const double nan = std::numeric_limits<double>::quiet_NaN();
            trace->points.push_back({static_cast<double>(t) * 1e-6, truth.speed_kph,
                                     have_speed ? believed_speed : nan, truth.brake_pressure_bar,
                                     have_pressure ? believed_pressure : nan, in_window});
        }
        if (in_window) {
            const VehicleState truth = source.at(static_cast<double>(t) * 1e-6);
            if (have_speed) {
                const double e = std::fabs(believed_speed - truth.speed_kph);
                r.max_speed_error_kph = std::max(r.max_speed_error_kph, e);
                speed_err_sum += e;
                ++speed_err_n;
            }
            if (have_pressure) {
                r.max_brake_error_bar =
                    std::max(r.max_brake_error_bar, std::fabs(believed_pressure - truth.brake_pressure_bar));
            }
        }
    }
    r.mean_speed_error_kph = speed_err_n == 0 ? 0.0 : speed_err_sum / static_cast<double>(speed_err_n);
    r.peak_bus_demand = load.peak_demand();

    if (detector) {
        const auto alerts = detector->alerts();
        if (trace) trace->alerts = alerts;
        r.alerts = alerts.size();
        for (const Alert& a : alerts) {
            if (!sc.has_attack() || a.t_us < sc.attack_start_us) {
                ++r.false_alarms;
            } else if (!r.first_alert_us) {
                r.first_alert_us = a.t_us;
                r.detection_latency_ms = static_cast<double>(a.t_us - sc.attack_start_us) / 1000.0;
            }
        }
    }
    return r;
}

// ------------------------------------------------------------------ scenarios

namespace {

Message forged_brake_off() { return encode(BrakeSignals{0.0, false, 0}); }

std::vector<std::unique_ptr<Attack>> one(std::unique_ptr<Attack> a) {
    std::vector<std::unique_ptr<Attack>> v;
    v.push_back(std::move(a));
    return v;
}

}  // namespace

std::vector<Scenario> standard_scenarios() {
    std::vector<Scenario> out;

    {
        Scenario s;
        s.name = "baseline";
        s.description = "no attack: false alarms and false rejects only";
        out.push_back(std::move(s));
    }
    {
        Scenario s;
        s.name = "injection";
        s.description = "forged ENGINE_STATUS (speed 0) at 100 Hz, no authentication attempt";
        s.attack_start_us = 3 * kSecond;
        s.attack_end_us = 4 * kSecond;
        s.make_attacks = [](const AttackContext&) {
            InjectionConfig c;
            c.name = "injection";
            c.start_us = 3 * kSecond;
            c.end_us = 4 * kSecond;
            c.make_frame = [](TimestampUs) { return encode(EngineSignals{9000.0, 100.0, 0.0, 7, 0}); };
            return one(std::make_unique<Injection>(c));
        };
        out.push_back(std::move(s));
    }
    {
        Scenario s;
        s.name = "spoof_blind_mac";
        s.description = "forged BRAKE_STATUS 'brakes off' during heavy braking, random MAC";
        s.attack_start_us = 6'200'000;
        s.attack_end_us = 7 * kSecond;
        s.sniffs = true;
        s.make_attacks = [](const AttackContext&) {
            InjectionConfig c;
            c.name = "spoof_blind_mac";
            c.start_us = 6'200'000;
            c.end_us = 7 * kSecond;
            c.make_frame = [](TimestampUs) { return forged_brake_off(); };
            c.auth = AuthMode::BogusMac;
            return one(std::make_unique<Injection>(c));
        };
        out.push_back(std::move(s));
    }
    {
        Scenario s;
        s.name = "replay";
        s.description = "genuine ENGINE_STATUS recorded at 2-3 s, replayed verbatim from 6.2 s";
        s.attack_start_us = 6'200'000;
        s.attack_end_us = 7'200'000;
        s.sniffs = true;
        s.make_attacks = [](const AttackContext&) {
            ReplayAttackConfig c;
            c.id = can_id::ENGINE_STATUS;
            c.record_start_us = 2 * kSecond;
            c.record_end_us = 3 * kSecond;
            c.replay_start_us = 6'200'000;
            return one(std::make_unique<ReplayAttack>(c));
        };
        out.push_back(std::move(s));
    }
    {
        Scenario s;
        s.name = "flood";
        s.description = "ID 0x000 at 10 000 frames/s for 2 s: denial of service";
        s.attack_start_us = 6 * kSecond;
        s.attack_end_us = 8 * kSecond;
        s.make_attacks = [](const AttackContext&) {
            FloodConfig c;
            c.start_us = 6 * kSecond;
            c.end_us = 8 * kSecond;
            return one(std::make_unique<Flood>(c));
        };
        out.push_back(std::move(s));
    }
    {
        Scenario s;
        s.name = "stolen_engine_key";
        s.description = "attacker holds the ENGINE key and signs forged BRAKE frames with it";
        s.attack_start_us = 6'200'000;
        s.attack_end_us = 7 * kSecond;
        s.sniffs = true;
        s.make_attacks = [](const AttackContext& ctx) {
            // The thief owns exactly one key. It tries to use it for the brake ID.
            const auto stolen = ctx.keys->key_for(can_id::ENGINE_STATUS);
            auto signer = std::make_shared<Authenticator>(std::make_shared<SharedKeyProvider>(
                *stolen, std::vector<std::uint32_t>{can_id::BRAKE_STATUS}));
            InjectionConfig c;
            c.name = "stolen_engine_key";
            c.start_us = 6'200'000;
            c.end_us = 7 * kSecond;
            c.make_frame = [](TimestampUs) { return forged_brake_off(); };
            c.auth = AuthMode::Signed;
            c.signer = std::move(signer);
            return one(std::make_unique<Injection>(c));
        };
        out.push_back(std::move(s));
    }
    {
        Scenario s;
        s.name = "insider_lie";
        s.description = "compromised engine ECU reports speed up to 40% low, correctly signed, slowly";
        s.attack_start_us = 2 * kSecond;
        s.attack_end_us = 5'900'000;
        s.engine_lie = [](const VehicleState& in) {
            const double t = in.t_s;
            double f = 1.0;
            if (t >= 2.0 && t <= 5.9) {
                if (t < 3.0) f = 1.0 - 0.4 * (t - 2.0);
                else if (t < 4.0) f = 0.6;
                else f = 1.0 - 0.4 * (5.9 - t) / 1.9;
            }
            VehicleState lied = in;
            lied.speed_kph *= f;
            return lied;
        };
        out.push_back(std::move(s));
    }
    return out;
}

std::vector<DefenceConfig> standard_defences() {
    std::vector<DefenceConfig> d(5);
    d[0].label = "none";
    d[1].label = "detector";
    d[1].detector = true;
    d[2].label = "auth/shared";
    d[2].authenticate = true;
    d[2].per_id_keys = false;
    d[3].label = "auth/per-id";
    d[3].authenticate = true;
    d[4].label = "auth/per-id+det";
    d[4].authenticate = true;
    d[4].detector = true;
    return d;
}

std::vector<RunMetrics> run_matrix(const StateSource& source, std::uint64_t seed) {
    std::vector<RunMetrics> out;
    const auto defences = standard_defences();
    for (const Scenario& s : standard_scenarios()) {
        for (const DefenceConfig& d : defences) out.push_back(run_scenario(source, s, d, seed));
    }
    return out;
}

// ------------------------------------------------------------------ reporting

std::string trace_file_stem(const std::string& scenario, const std::string& defence) {
    std::string out = "trace_" + scenario + "_" + defence;
    for (char& c : out) {
        const bool ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
                        c == '_' || c == '-';
        if (!ok) c = '_';
    }
    return out;
}

void write_trace_csv(const RunTrace& trace, std::ostream& out) {
    out << "t_s,true_speed_kph,believed_speed_kph,true_pressure_bar,believed_pressure_bar,in_attack\n";
    char buf[192];
    const auto cell = [](double v) {
        if (std::isnan(v)) return std::string();
        char b[32];
        std::snprintf(b, sizeof b, "%.2f", v);
        return std::string(b);
    };
    for (const TracePoint& p : trace.points) {
        std::snprintf(buf, sizeof buf, "%.2f,%.2f,%s,%.2f,%s,%d\n", p.t_s, p.true_speed_kph,
                      cell(p.believed_speed_kph).c_str(), p.true_pressure_bar,
                      cell(p.believed_pressure_bar).c_str(), p.in_attack_window ? 1 : 0);
        out << buf;
    }
}

void write_matrix_csv(const std::vector<RunMetrics>& rows, std::ostream& out) {
    out << "scenario,defence,legit_offered,legit_on_bus,legit_lost_to_load,attack_offered,"
           "attack_on_bus,attack_accepted,attack_rejected,legit_accepted,legit_rejected,alerts,"
           "false_alarms,detection_latency_ms,max_speed_error_kph,mean_speed_error_kph,"
           "max_brake_error_bar,peak_bus_demand\n";
    char buf[512];
    for (const RunMetrics& m : rows) {
        std::string latency;
        if (m.detection_latency_ms) {
            char b[32];
            std::snprintf(b, sizeof b, "%.1f", *m.detection_latency_ms);
            latency = b;
        }
        std::snprintf(buf, sizeof buf,
                      "%s,%s,%llu,%llu,%llu,%llu,%llu,%llu,%llu,%llu,%llu,%zu,%zu,%s,%.1f,%.1f,%.1f,%.2f\n",
                      m.scenario.c_str(), m.defence.c_str(),
                      static_cast<unsigned long long>(m.legit_offered),
                      static_cast<unsigned long long>(m.legit_on_bus),
                      static_cast<unsigned long long>(m.legit_lost_to_load()),
                      static_cast<unsigned long long>(m.attack_offered),
                      static_cast<unsigned long long>(m.attack_on_bus),
                      static_cast<unsigned long long>(m.attack_accepted),
                      static_cast<unsigned long long>(m.attack_rejected()),
                      static_cast<unsigned long long>(m.legit_accepted),
                      static_cast<unsigned long long>(m.legit_rejected), m.alerts, m.false_alarms,
                      latency.c_str(), m.max_speed_error_kph, m.mean_speed_error_kph,
                      m.max_brake_error_bar, m.peak_bus_demand);
        out << buf;
    }
}

std::string format_matrix_table(const std::vector<RunMetrics>& rows) {
    std::ostringstream out;
    char buf[256];
    std::snprintf(buf, sizeof buf, "%-18s %-16s %9s %9s %9s %9s %7s %8s %9s %8s\n", "scenario",
                  "defence", "atk-bus", "atk-ACC", "leg-rej", "leg-lost", "alerts", "lat(ms)",
                  "max-dV", "max-dP");
    out << buf;
    std::string last;
    for (const RunMetrics& m : rows) {
        if (!last.empty() && m.scenario != last) out << '\n';
        last = m.scenario;
        char lat[16];
        if (m.detection_latency_ms) {
            std::snprintf(lat, sizeof lat, "%.0f", *m.detection_latency_ms);
        } else {
            std::snprintf(lat, sizeof lat, "-");
        }
        std::snprintf(buf, sizeof buf, "%-18s %-16s %9llu %9llu %9llu %9llu %7zu %8s %9.1f %8.1f\n",
                      m.scenario.c_str(), m.defence.c_str(),
                      static_cast<unsigned long long>(m.attack_on_bus),
                      static_cast<unsigned long long>(m.attack_accepted),
                      static_cast<unsigned long long>(m.legit_rejected),
                      static_cast<unsigned long long>(m.legit_lost_to_load()), m.alerts, lat,
                      m.max_speed_error_kph, m.max_brake_error_bar);
        out << buf;
    }
    return out.str();
}

}  // namespace securecan
