#pragma once

#include <chrono>
#include <cstdint>
#include <string>
#include <unordered_map>

namespace securecan {

// A single simulated CAN-style frame.
// Real CAN frames carry raw bytes; we carry named signals instead so the
// simulation stays readable. The arbitration_id still models real CAN
// priority semantics (lower id = higher bus priority).
struct Message {
    uint32_t arbitration_id;                       // bus priority, lower wins
    std::string sender;                             // e.g. "EngineECU"
    uint64_t timestamp_ns;                          // send time
    uint32_t sequence;                               // per-sender counter, used later for replay defence
    std::unordered_map<std::string, double> signals; // e.g. {"rpm": 11437.0}

    static uint64_t nowNanos() {
        return std::chrono::duration_cast<std::chrono::nanoseconds>(
                   std::chrono::steady_clock::now().time_since_epoch())
            .count();
    }
};

} // namespace securecan