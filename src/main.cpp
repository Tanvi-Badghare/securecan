// SecureCAN Milestone A demo.
//
//   securecan                      deterministic run of the demo lap -> results/run.jsonl
//   securecan --mode live          same lap in real time on ECU threads
//   securecan --duration 5 --out results/short.jsonl
//
// Deterministic mode uses a manual clock and tick_once(): no threads, no
// sleeping, byte-identical output on every run.

#include <algorithm>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <exception>
#include <filesystem>
#include <iostream>
#include <map>
#include <mutex>
#include <string>
#include <thread>

#include <securecan/bus/Bus.hpp>
#include <securecan/bus/JsonLogger.hpp>
#include <securecan/bus/MessageId.hpp>
#include <securecan/bus/SignalCodec.hpp>
#include <securecan/ecu/BrakeECU.hpp>
#include <securecan/ecu/EngineECU.hpp>
#include <securecan/sim/DemoScenario.hpp>

namespace {

struct Options {
    bool live = false;
    double duration_s = -1.0;  // < 0: use the scenario length
    std::string out_path = "results/run.jsonl";
    bool help = false;
};

void print_usage() {
    std::cout << "Usage: securecan [--mode deterministic|live] [--duration SECONDS] [--out FILE]\n"
                 "  --mode      deterministic (default): manual clock, no threads, reproducible\n"
                 "              live: one thread per ECU, real time\n"
                 "  --duration  seconds to simulate (default: whole demo scenario)\n"
                 "  --out       JSON Lines output file (default: results/run.jsonl)\n";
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

    void on_message(const securecan::Message& m) {
        std::lock_guard<std::mutex> lock(mutex);
        ++frames_per_id[m.id];
        if (const auto e = securecan::decode_engine(m)) {
            peak_speed_kph = std::max(peak_speed_kph, e->speed_kph);
        } else if (const auto b = securecan::decode_brake(m)) {
            peak_brake_bar = std::max(peak_brake_bar, b->pressure_bar);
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
        const auto scenario = make_demo_scenario();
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

        if (opt.live) {
            std::cout << "Live run, " << duration_s << " s ...\n";
            engine.start();
            brake.start();
            std::this_thread::sleep_for(std::chrono::duration<double>(duration_s));
            engine.stop();
            brake.stop();
        } else {
            std::cout << "Deterministic run, " << duration_s << " s of simulated time ...\n";
            const auto step_us = static_cast<TimestampUs>(engine.period().count());
            const auto end_us = static_cast<TimestampUs>(duration_s * 1e6);
            for (TimestampUs t = 0; t <= end_us; t += step_us) {
                manual_now_us = t;
                engine.tick_once(t);
                brake.tick_once(t);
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
        std::cout << "Tick errors      : " << (engine.tick_errors() + brake.tick_errors()) << '\n'
                  << "Handler errors   : " << bus.handler_error_count() << '\n';
        if (opt.live) {
            std::cout << "Overruns         : " << (engine.overruns() + brake.overruns()) << '\n';
        }
        std::cout << "Log written to   : " << opt.out_path << " (" << logger.lines_written()
                  << " lines)\n";
        return 0;
    } catch (const std::exception& e) {
        std::cerr << "error: " << e.what() << '\n';
        return 1;
    }
}
