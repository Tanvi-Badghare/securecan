#include <securecan/ecu/ECU.hpp>

#include <stdexcept>
#include <utility>

namespace securecan {

ECU::ECU(std::string name, Bus& bus, NodeId node_id, std::chrono::microseconds period)
    : bus_(bus), name_(std::move(name)), node_id_(node_id), period_(period) {
    if (period_ <= std::chrono::microseconds::zero()) {
        throw std::invalid_argument("ECU: period must be positive");
    }
}

ECU::~ECU() { stop(); }

void ECU::start() {
    std::lock_guard<std::mutex> lock(lifecycle_mutex_);
    if (running_.load()) return;
    running_.store(true);
    thread_ = std::thread([this] { run(); });
}

void ECU::stop() {
    std::lock_guard<std::mutex> lock(lifecycle_mutex_);
    running_.store(false);
    if (thread_.joinable()) thread_.join();
}

void ECU::tick_once(TimestampUs now_us) {
    try {
        on_tick(now_us);
    } catch (...) {
        ++tick_errors_;
    }
    ++ticks_;
}

void ECU::run() {
    using clock = std::chrono::steady_clock;
    auto next = clock::now();
    while (running_.load()) {
        tick_once(bus_.now_us());

        next += period_;  // absolute schedule: work time does not accumulate as drift
        const auto now = clock::now();
        if (next < now) {  // fell behind: skip missed slots instead of bursting
            ++overruns_;
            next = now;
        }
        std::this_thread::sleep_until(next);
    }
}

}  // namespace securecan
