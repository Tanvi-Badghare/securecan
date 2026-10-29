#pragma once

#include <cstdint>
#include <map>
#include <mutex>
#include <vector>

#include <securecan/bus/Bus.hpp>

namespace securecan {

struct BusLoadConfig {
    double bitrate_bps = 500'000.0;     ///< classic high-speed CAN
    TimestampUs window_us = 10'000;     ///< one flush = one 10 ms slice of bus time
    unsigned frame_overhead_bits = 47;  ///< SOF, ID, control, CRC, ACK, EOF, interframe space
    unsigned trailer_bytes = 8;         ///< extra bytes a security trailer adds
};

/// A crude but honest model of bus capacity and arbitration, so a flooding
/// attack actually costs something.
///
/// Each flush() represents one window of bus time with a fixed bit budget
/// (bitrate x window). Frames offered during the window are admitted in
/// PRIORITY order, lowest CAN ID first and first-come first-served among equal
/// IDs, until the next frame no longer fits. Everything left over is dropped,
/// and counted. Admitted frames are then published on the Bus.
///
/// Deliberate simplifications (state them in docs/limitations.md): no bit
/// stuffing (optimistic), no error frames or bus-off, and losers are dropped
/// rather than retried (periodic ECUs send fresh data next period anyway).
///
/// Thread-safe: offer() may be called from several ECU threads.
class BusLoadModel {
public:
    explicit BusLoadModel(BusLoadConfig config = BusLoadConfig{});

    void offer(Message m);

    /// Admits by priority within the budget and publishes. Returns frames admitted.
    std::size_t flush(Bus& bus);

    [[nodiscard]] std::uint64_t frame_bits(const Message& m) const;
    [[nodiscard]] std::uint64_t budget_bits() const;

    [[nodiscard]] std::uint64_t offered() const;
    [[nodiscard]] std::uint64_t admitted() const;
    [[nodiscard]] std::uint64_t dropped() const;
    [[nodiscard]] std::uint64_t dropped_for(std::uint32_t can_id) const;
    [[nodiscard]] double last_utilisation() const;   ///< bits used / budget in the last window (<= 1)
    [[nodiscard]] double peak_demand() const;        ///< offered bits / budget, worst window (can exceed 1)

private:
    BusLoadConfig config_;
    mutable std::mutex mutex_;
    std::vector<Message> queue_;
    std::map<std::uint32_t, std::uint64_t> dropped_by_id_;
    std::uint64_t offered_ = 0;
    std::uint64_t admitted_ = 0;
    std::uint64_t dropped_ = 0;
    double last_utilisation_ = 0.0;
    double peak_demand_ = 0.0;
};

}  // namespace securecan
