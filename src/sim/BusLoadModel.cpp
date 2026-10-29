#include <securecan/sim/BusLoadModel.hpp>

#include <algorithm>
#include <utility>

namespace securecan {

BusLoadModel::BusLoadModel(BusLoadConfig config) : config_(config) {}

std::uint64_t BusLoadModel::frame_bits(const Message& m) const {
    const std::uint64_t payload = static_cast<std::uint64_t>(m.dlc) + (m.auth ? config_.trailer_bytes : 0U);
    return config_.frame_overhead_bits + 8U * payload;
}

std::uint64_t BusLoadModel::budget_bits() const {
    return static_cast<std::uint64_t>(config_.bitrate_bps * static_cast<double>(config_.window_us) * 1e-6);
}

void BusLoadModel::offer(Message m) {
    std::lock_guard<std::mutex> lock(mutex_);
    ++offered_;
    queue_.push_back(std::move(m));
}

std::size_t BusLoadModel::flush(Bus& bus) {
    std::vector<Message> window;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        window.swap(queue_);
    }
    // Lowest ID wins; stable, so equal IDs keep their arrival order.
    std::stable_sort(window.begin(), window.end(),
                     [](const Message& a, const Message& b) { return a.id < b.id; });

    const std::uint64_t budget = budget_bits();
    std::uint64_t demand = 0;
    for (const Message& m : window) demand += frame_bits(m);

    std::uint64_t used = 0;
    std::size_t admitted = 0;
    std::size_t i = 0;
    for (; i < window.size(); ++i) {
        const std::uint64_t cost = frame_bits(window[i]);
        if (used + cost > budget) break;  // the bus is busy for the rest of the window
        used += cost;
        ++admitted;
    }

    {
        std::lock_guard<std::mutex> lock(mutex_);
        admitted_ += admitted;
        dropped_ += window.size() - admitted;
        for (std::size_t j = admitted; j < window.size(); ++j) ++dropped_by_id_[window[j].id];
        last_utilisation_ = budget == 0 ? 0.0 : static_cast<double>(used) / static_cast<double>(budget);
        const double d = budget == 0 ? 0.0 : static_cast<double>(demand) / static_cast<double>(budget);
        peak_demand_ = std::max(peak_demand_, d);
    }
    for (std::size_t j = 0; j < admitted; ++j) bus.publish(std::move(window[j]));
    return admitted;
}

std::uint64_t BusLoadModel::offered() const {
    std::lock_guard<std::mutex> lock(mutex_);
    return offered_;
}
std::uint64_t BusLoadModel::admitted() const {
    std::lock_guard<std::mutex> lock(mutex_);
    return admitted_;
}
std::uint64_t BusLoadModel::dropped() const {
    std::lock_guard<std::mutex> lock(mutex_);
    return dropped_;
}
std::uint64_t BusLoadModel::dropped_for(std::uint32_t can_id) const {
    std::lock_guard<std::mutex> lock(mutex_);
    const auto it = dropped_by_id_.find(can_id);
    return it == dropped_by_id_.end() ? 0U : it->second;
}
double BusLoadModel::last_utilisation() const {
    std::lock_guard<std::mutex> lock(mutex_);
    return last_utilisation_;
}
double BusLoadModel::peak_demand() const {
    std::lock_guard<std::mutex> lock(mutex_);
    return peak_demand_;
}

}  // namespace securecan
