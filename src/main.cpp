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
#include <chrono>
#include <cmath>
#include <cstdint>
#include <cstdio>
#include <exception>
#include <filesystem>
#include <iostream>
#include <map>
#include <mutex>
#include <fstream>
#include <stdexcept>
#include <string>
#include <thread>

#include <securecan/bus/Bus.hpp>
#include <securecan/bus/JsonLogger.hpp>
#include <securecan/bus/MessageId.hpp>
#include <securecan/bus/SignalCodec.hpp>
#include <securecan/ecu/BrakeECU.hpp>
#include <securecan/ecu/EngineECU.hpp>
#include <securecan/ecu/SteeringECU.hpp>
#include <securecan/sim/DemoScenario.hpp>
#include <securecan/sim/TelemetryReplay.hpp>

namespace {

struct Options {
    bool live = false;
    double duration_s = -1.0;  // < 0: use the scenario length
    std::string out_path = "results/run.jsonl";
    std::string csv_path;         // empty: use the built-in demo lap
    std::string export_csv_path;  // non-empty: write the demo lap here and exit
    bool help = false;
};

void print_usage() {
    std::cout << "Usage: securecan [--mode deterministic|live] [--duration SECONDS] [--out FILE]\n"
                 "                 [--csv FILE | --export-demo-csv FILE]\n"
                 "  --mode      deterministic (default): manual clock, no threads, reproducible\n"
                 "              live: one thread per ECU, real time\n"
                 "  --duration  seconds to simulate (default: whole demo scenario)\n"
                 "  --out       JSON Lines output file (default: results/run.jsonl)\n"
                 "  --csv       replay this telemetry CSV (see data/README.md) instead of the demo lap\n"
                 "  --export-demo-csv  write the demo lap as a 10 Hz CSV and exit\n";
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

        EngineECU engine(bus, *scenario);
        BrakeECU brake(bus, *scenario);
        SteeringECU steering(bus, *scenario);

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
        return 0;
    } catch (const std::exception& e) {
        std::cerr << "error: " << e.what() << '\n';
        return 1;
    }
}