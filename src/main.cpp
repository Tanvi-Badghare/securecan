// SecureCAN Milestone A demo.
//
//   securecan                          deterministic run of the demo lap -> results/run.jsonl
//   securecan --mode live              same lap in real time on ECU threads
//   securecan --duration 5 --out results/short.jsonl
//   securecan --csv data/sample_lap.csv    replay a telemetry CSV instead of the demo lap
//   securecan --export-demo-csv data/sample_lap.csv    write the demo lap as a CSV and exit
//
// Deterministic mode uses a manual clock and tick_once(): no threads, no
// sleeping, byte-identical output on every run.

#include <algorithm>
#include <cctype>
#include <chrono>
#include <cmath>
#include <cstdint>
#include <cstdio>
#include <exception>
#include <filesystem>
#include <iostream>
#include <map>
#include <memory>
#include <mutex>
#include <fstream>
#include <stdexcept>
#include <string>
#include <thread>
#include <vector>

#include <securecan/attack/Scenario.hpp>
#include <securecan/attack/ScenarioFile.hpp>
#include <securecan/bus/Bus.hpp>
#include <securecan/bus/JsonLogger.hpp>
#include <securecan/bus/MessageId.hpp>
#include <securecan/bus/SignalCodec.hpp>
#include <securecan/detection/Detector.hpp>
#include <securecan/detection/rules/CrossSignalRule.hpp>
#include <securecan/detection/rules/SignalRangeRule.hpp>
#include <securecan/ecu/BrakeECU.hpp>
#include <securecan/ecu/EngineECU.hpp>
#include <securecan/ecu/SteeringECU.hpp>
#include <securecan/security/SecureReceiver.hpp>
#include <securecan/sim/DemoScenario.hpp>
#include <securecan/sim/TelemetryReplay.hpp>

namespace {

struct Options {
    bool live = false;
    double duration_s = -1.0;  // < 0: use the scenario length
    std::string out_path = "results/run.jsonl";
    std::string csv_path;         // empty: use the built-in demo lap
    std::string export_csv_path;  // non-empty: write the demo lap here and exit
    bool secure = false;          // sign every frame and verify at the receiver
    bool evaluate = false;        // run the attack/defence matrix and exit
    std::string scenario_path;    // non-empty: run this scenario file and exit
    std::string defence_choice;   // with --scenario: "all" or a standard defence label
    bool trace = false;           // with --scenario: also write trace/frames/alerts files for plotting
    std::string results_dir = "results";
    bool help = false;
};

void print_usage() {
    std::cout << "Usage: securecan [--mode deterministic|live] [--duration SECONDS] [--out FILE]\n"
                 "                 [--csv FILE | --export-demo-csv FILE] [--secure]\n"
                 "       securecan --evaluate [--results-dir DIR]\n"
                 "       securecan --scenario FILE [--defence all|LABEL] [--results-dir DIR]\n"
                 "  --mode      deterministic (default): manual clock, no threads, reproducible\n"
                 "              live: one thread per ECU, real time\n"
                 "  --duration  seconds to simulate (default: whole demo scenario)\n"
                 "  --out       JSON Lines output file (default: results/run.jsonl)\n"
                 "  --csv       replay this telemetry CSV (see data/README.md) instead of the demo lap\n"
                 "  --export-demo-csv  write the demo lap as a 10 Hz CSV and exit\n"
                 "  --secure    ECUs sign every frame (HMAC + counter); a receiver verifies them\n"
                 "  --scenario  run one scenario file (see examples/) on the demo lap and exit. Uses the\n"
                 "              file's own defence, or all five standard ones if it names none;\n"
                 "              --defence all|none|detector|auth/shared|auth/per-id|auth/per-id+det overrides\n"
                 "  --trace     with --scenario: also write trace_*.csv, frames_*.jsonl and alerts_*.jsonl\n"
                 "              (what the consumer believed vs the truth) for tools/plot_trace.py\n"
                 "  --evaluate  run every attack against every defence on the demo lap, print the\n"
                 "              table and write attack_matrix.csv (default dir: results)\n";
}

// Returns false on a usage error.
bool parse_args(int argc, char** argv, Options& opt) {
    for (int i = 1; i < argc; ++i) {
        const std::string arg = argv[i];
        const auto value = [&](std::string& dst) {
            if (i + 1 >= argc) return false;
            dst = argv[++i];
            return true;
        };
        std::string v;
        if (arg == "--help" || arg == "-h") {
            opt.help = true;
        } else if (arg == "--mode") {
            if (!value(v) || (v != "live" && v != "deterministic")) return false;
            opt.live = (v == "live");
        } else if (arg == "--duration") {
            if (!value(v)) return false;
            try {
                opt.duration_s = std::stod(v);
            } catch (const std::exception&) {
                return false;
            }
            if (opt.duration_s <= 0.0) return false;
        } else if (arg == "--out") {
            if (!value(opt.out_path)) return false;
        } else if (arg == "--secure") {
            opt.secure = true;
        } else if (arg == "--evaluate") {
            opt.evaluate = true;
        } else if (arg == "--scenario") {
            if (!value(opt.scenario_path)) return false;
        } else if (arg == "--trace") {
            opt.trace = true;
        } else if (arg == "--defence") {
            if (!value(opt.defence_choice)) return false;
        } else if (arg == "--results-dir") {
            if (!value(opt.results_dir)) return false;
        } else if (arg == "--csv") {
            if (!value(opt.csv_path)) return false;
        } else if (arg == "--export-demo-csv") {
            if (!value(opt.export_csv_path)) return false;
        } else {
            return false;
        }
    }
    return true;
}

/// Counts frames per ID and tracks a few headline numbers for the summary.
struct Summary {
    std::mutex mutex;
    std::map<std::uint32_t, std::uint64_t> frames_per_id;
    double peak_speed_kph = 0.0;
    double peak_brake_bar = 0.0;
    double peak_steering_deg = 0.0;  // largest magnitude, either direction

    void on_message(const securecan::Message& m) {
        std::lock_guard<std::mutex> lock(mutex);
        ++frames_per_id[m.id];
        if (const auto e = securecan::decode_engine(m)) {
            peak_speed_kph = std::max(peak_speed_kph, e->speed_kph);
        } else if (const auto b = securecan::decode_brake(m)) {
            peak_brake_bar = std::max(peak_brake_bar, b->pressure_bar);
        } else if (const auto st = securecan::decode_steering(m)) {
            peak_steering_deg = std::max(peak_steering_deg, std::abs(st->angle_deg));
        }
    }
};

}  // namespace

int main(int argc, char** argv) {
    using namespace securecan;

    Options opt;
    if (!parse_args(argc, argv, opt)) {
        print_usage();
        return 2;
    }
    if (opt.help) {
        print_usage();
        return 0;
    }

    try {
        if (!opt.scenario_path.empty()) {
            const ScenarioSpec spec = load_scenario_file(opt.scenario_path);
            std::vector<DefenceConfig> defences;
            if (opt.defence_choice.empty() && spec.defence) {
                defences.push_back(*spec.defence);
            } else if (opt.defence_choice.empty() || opt.defence_choice == "all") {
                defences = standard_defences();
            } else {
                for (const DefenceConfig& d : standard_defences()) {
                    if (d.label == opt.defence_choice) defences.push_back(d);
                }
                if (defences.empty()) {
                    throw std::runtime_error("unknown defence '" + opt.defence_choice +
                                             "' (all, none, detector, auth/shared, auth/per-id, auth/per-id+det)");
                }
            }
            const auto lap = make_demo_scenario();
            std::vector<RunMetrics> rows;
            std::filesystem::create_directories(opt.results_dir);
            for (const DefenceConfig& d : defences) {
                RunTrace trace;
                rows.push_back(run_scenario(*lap, spec.scenario, d, 1, opt.trace ? &trace : nullptr));
                if (!opt.trace) continue;
                const std::string stem = trace_file_stem(spec.scenario.name, d.label);
                const std::filesystem::path dir(opt.results_dir);
                std::ofstream csv_trace(dir / (stem + ".csv"));
                write_trace_csv(trace, csv_trace);
                std::ofstream frames(dir / ("frames_" + stem.substr(6) + ".jsonl"));
                for (const Message& m : trace.frames) frames << JsonLogger::format(m) << '\n';
                std::ofstream alerts(dir / ("alerts_" + stem.substr(6) + ".jsonl"));
                for (const Alert& a : trace.alerts) alerts << to_json(a) << '\n';
                std::cout << "Trace written    : " << (dir / (stem + ".csv")).string() << '\n';
            }

            std::cout << "Scenario '" << spec.scenario.name << "': " << spec.scenario.description << "\n\n"
                      << format_matrix_table(rows);
            std::string safe = spec.scenario.name;
            for (char& c : safe) {
                if (!std::isalnum(static_cast<unsigned char>(c)) && c != '_' && c != '-') c = '_';
            }
            std::filesystem::create_directories(opt.results_dir);
            const std::filesystem::path csv_out =
                std::filesystem::path(opt.results_dir) / ("scenario_" + safe + ".csv");
            std::ofstream csv(csv_out);
            if (!csv) throw std::runtime_error("cannot write " + csv_out.string());
            write_matrix_csv(rows, csv);
            std::cout << "\nWrote " << csv_out.string() << '\n';
            return 0;
        }

        if (opt.evaluate) {
            const auto lap = make_demo_scenario();
            const auto rows = run_matrix(*lap);
            std::cout << "Attack x defence matrix on the demo lap (deterministic, seed 1)\n"
                         "atk-bus: attack frames that reached the bus   atk-ACC: forgeries the consumer believed\n"
                         "leg-rej: genuine frames wrongly rejected     leg-lost: genuine frames starved of bus time\n"
                         "lat(ms): detection latency                   max-dV/max-dP: worst speed / brake error\n\n"
                      << format_matrix_table(rows);
            std::filesystem::create_directories(opt.results_dir);
            const std::filesystem::path csv_out = std::filesystem::path(opt.results_dir) / "attack_matrix.csv";
            std::ofstream csv(csv_out);
            if (!csv) throw std::runtime_error("cannot write " + csv_out.string());
            write_matrix_csv(rows, csv);
            std::cout << "\nWrote " << csv_out.string() << '\n';
            return 0;
        }

        if (!opt.export_csv_path.empty()) {
            const auto demo = make_demo_scenario();
            const std::filesystem::path p(opt.export_csv_path);
            if (p.has_parent_path()) std::filesystem::create_directories(p.parent_path());
            std::ofstream out(opt.export_csv_path);
            if (!out) throw std::runtime_error("cannot write " + opt.export_csv_path);
            write_telemetry_csv(*demo, out, 10.0);
            std::cout << "Wrote the demo lap (synthetic) to " << opt.export_csv_path << '\n';
            return 0;
        }

        LoadReport load_report;
        const std::unique_ptr<StateSource> scenario =
            opt.csv_path.empty() ? make_demo_scenario()
                                 : make_replay_source(opt.csv_path, ReplayConfig{}, &load_report);
        if (!opt.csv_path.empty()) {
            std::cout << "Replaying " << opt.csv_path << ": " << load_report.rows_used << " of "
                      << load_report.rows_read << " rows used, " << load_report.duration_s
                      << " s (dropped: " << load_report.rows_dropped_invalid << " invalid, "
                      << load_report.rows_dropped_non_monotonic << " non-monotonic; "
                      << load_report.values_clamped << " values clamped)\n"
                      << "Steering and brake pressure are DERIVED, not measured.\n";
        }
        const double duration_s = opt.duration_s > 0.0 ? opt.duration_s : scenario->duration_s();

        const std::filesystem::path out_path(opt.out_path);
        if (out_path.has_parent_path()) {
            std::filesystem::create_directories(out_path.parent_path());
        }

        // Deterministic mode drives the bus clock by hand.
        TimestampUs manual_now_us = 0;
        Bus bus(opt.live ? Bus::steady_time_source()
                         : Bus::TimeSource([&manual_now_us] { return manual_now_us; }));

        // Declaration order matters: logger and summary are created BEFORE the
        // ECUs so they are destroyed AFTER them (publishers stop first).
        JsonLogger logger(bus, opt.out_path);
        Summary summary;
        bus.subscribe([&summary](const Message& m) { summary.on_message(m); });

        // Detector: also before the ECUs, for the same lifetime reason.
        // The speed/rpm/gear check needs a gear-ratio table. Only the built-in
        // demo lap has a known one; a replayed CSV would need calibration first,
        // so that single check stays off there rather than raising false alarms.
        Detector detector(bus);
        detector.add_rule(std::make_unique<SignalRangeRule>());
        CrossSignalConfig cross;
        if (opt.csv_path.empty()) {
            for (int g = 1; g <= 8; ++g) {
                cross.rpm_per_kph[static_cast<std::size_t>(g)] = demo_rpm_per_kph(g);
            }
        } else {
            std::cout << "Speed/rpm/gear check is OFF for replayed CSVs (no calibrated gear ratios).\n";
        }
        detector.add_rule(std::make_unique<CrossSignalRule>(cross));

        // Secure mode: a receiver in front of the consumer side. Before the ECUs, like the others.
        constexpr std::uint64_t kDemoKeySeed = 1;
        std::shared_ptr<const KeyProvider> keys;
        std::shared_ptr<Authenticator> verifier;
        std::unique_ptr<SecureReceiver> receiver;
        if (opt.secure) {
            std::cout << "Secure mode: keys come from a public demo seed. NOT secret; simulation only.\n";
            keys = std::make_shared<PerIdKeyProvider>(
                key_from_seed(kDemoKeySeed),
                std::vector<std::uint32_t>{can_id::BRAKE_STATUS, can_id::ENGINE_STATUS,
                                           can_id::STEERING_STATUS});
            verifier = std::make_shared<Authenticator>(keys);
            receiver = std::make_unique<SecureReceiver>(bus, verifier);
        }

        EngineECU engine(bus, *scenario);
        BrakeECU brake(bus, *scenario);
        SteeringECU steering(bus, *scenario);
        if (opt.secure) {
            const auto sign_only = [&keys](std::uint32_t id) {
                return std::make_shared<Authenticator>(
                    std::make_shared<RestrictedKeyProvider>(keys, std::vector<std::uint32_t>{id}));
            };
            engine.set_signer(sign_only(can_id::ENGINE_STATUS));
            brake.set_signer(sign_only(can_id::BRAKE_STATUS));
            steering.set_signer(sign_only(can_id::STEERING_STATUS));
        }

        if (opt.live) {
            std::cout << "Live run, " << duration_s << " s ...\n";
            engine.start();
            brake.start();
            steering.start();
            std::this_thread::sleep_for(std::chrono::duration<double>(duration_s));
            engine.stop();
            brake.stop();
            steering.stop();
        } else {
            std::cout << "Deterministic run, " << duration_s << " s of simulated time ...\n";
            const auto step_us = static_cast<TimestampUs>(engine.period().count());
            const auto end_us = static_cast<TimestampUs>(duration_s * 1e6);
            for (TimestampUs t = 0; t <= end_us; t += step_us) {
                manual_now_us = t;
                engine.tick_once(t);
                brake.tick_once(t);
                steering.tick_once(t);
            }
        }
        logger.flush();

        std::cout << "\nFrames published : " << bus.published_count() << '\n';
        for (const auto& [id, count] : summary.frames_per_id) {
            std::printf("  0x%03X %-15s %llu\n", static_cast<unsigned>(id), name_of(id),
                        static_cast<unsigned long long>(count));
        }
        std::printf("Peak speed       : %.1f km/h\n", summary.peak_speed_kph);
        std::printf("Peak brake       : %.1f bar\n", summary.peak_brake_bar);
        std::printf("Peak steering    : %.1f deg\n", summary.peak_steering_deg);
        std::cout << "Tick errors      : " << (engine.tick_errors() + brake.tick_errors() + steering.tick_errors()) << '\n'
                  << "Handler errors   : " << bus.handler_error_count() << '\n';
        if (opt.live) {
            std::cout << "Overruns         : " << (engine.overruns() + brake.overruns() + steering.overruns()) << '\n';
        }
        std::cout << "Log written to   : " << opt.out_path << " (" << logger.lines_written()
                  << " lines)\n";

        if (opt.secure) {
            std::cout << "Secure receiver  : " << receiver->accepted() << " accepted, "
                      << receiver->rejected() << " rejected";
            for (std::size_t v = 1; v < kVerdictCount; ++v) {
                const auto n = verifier->count(static_cast<Verdict>(v));
                if (n > 0) std::cout << ", " << to_string(static_cast<Verdict>(v)) << " " << n;
            }
            std::cout << "\nTx failures      : "
                      << (engine.tx_failures() + brake.tx_failures() + steering.tx_failures()) << '\n';
        }

        // Detection summary and alert log (JSON Lines, next to the frame log).
        const auto alerts = detector.alerts();
        std::map<std::string, std::size_t> per_rule;
        for (const Alert& a : alerts) ++per_rule[a.rule];
        std::cout << "Alerts           : " << alerts.size() << " (" << detector.alerts_suppressed()
                  << " suppressed by cooldown) over " << detector.messages_seen() << " frames\n";
        for (const auto& [rule, n] : per_rule) std::cout << "  " << rule << ": " << n << '\n';
        if (!alerts.empty()) {
            std::cout << "First alert      : t = " << static_cast<double>(alerts.front().t_us) * 1e-6
                      << " s, " << alerts.front().rule << '\n';
        }
        std::filesystem::path alert_path(opt.out_path);
        alert_path.replace_extension(".alerts.jsonl");
        std::ofstream alert_out(alert_path);
        if (!alert_out) throw std::runtime_error("cannot write " + alert_path.string());
        for (const Alert& a : alerts) alert_out << to_json(a) << '\n';
        std::cout << "Alerts written to: " << alert_path.string() << '\n';
        return 0;
    } catch (const std::exception& e) {
        std::cerr << "error: " << e.what() << '\n';
        return 1;
    }
}
