#pragma once

#include <cstdint>
#include <fstream>
#include <mutex>
#include <string>

#include <securecan/bus/Bus.hpp>

namespace securecan {

/// Subscribes to a Bus and writes one JSON object per frame (JSON Lines).
///
/// Example line:
///   {"t_us":120000,"id":"0x110","name":"ENGINE_STATUS","sender":1,"dlc":8,
///    "data":"E0 2E ...","signals":{"rpm":12000,...}}
///
/// `signals` is null for unknown IDs or frames that fail to decode. Number
/// formatting is fixed, so two deterministic runs produce identical files.
///
/// Lifetime: construct the logger BEFORE the ECUs that publish to the bus so
/// it is destroyed AFTER them (see the lifetime rule in Bus.hpp).
class JsonLogger {
public:
    /// Throws std::runtime_error if the file cannot be opened.
    JsonLogger(Bus& bus, const std::string& path);
    ~JsonLogger();

    JsonLogger(const JsonLogger&) = delete;
    JsonLogger& operator=(const JsonLogger&) = delete;

    void flush();
    [[nodiscard]] std::uint64_t lines_written() const;

    /// Formats one frame as a JSON line (no trailing newline). Public so it can be unit-tested.
    [[nodiscard]] static std::string format(const Message& m);

private:
    void write(const Message& m);

    Bus& bus_;
    Bus::SubscriptionId subscription_ = 0;
    std::ofstream out_;
    mutable std::mutex mutex_;
    std::uint64_t lines_ = 0;
};

}  // namespace securecan
