#include "securecan/ecu/TelemetryReplay.hpp"

#include <cmath>
#include <fstream>
#include <sstream>

namespace securecan {

std::optional<TelemetryReplay> TelemetryReplay::loadFromCsv(const std::string& path) {
    std::ifstream file(path);
    if (!file.is_open()) {
        return std::nullopt;
    }

    TelemetryReplay replay;
    std::string line;
    bool first_line = true;

    while (std::getline(file, line)) {
        if (first_line) {
            first_line = false; // skip header row
            continue;
        }
        if (line.empty()) continue;

        std::stringstream ss(line);
        std::string field;
        TelemetryRow row{};

        std::getline(ss, field, ','); row.time_s = std::stod(field);
        std::getline(ss, field, ','); row.speed_kmh = std::stod(field);
        std::getline(ss, field, ','); row.rpm = std::stod(field);
        std::getline(ss, field, ','); row.throttle_pct = std::stod(field);
        std::getline(ss, field, ','); row.brake_on = (std::stoi(field) != 0);
        std::getline(ss, field, ','); row.ngear = std::stoi(field);
        std::getline(ss, field, ','); row.distance_m = std::stod(field);

        replay.rows_.push_back(row);
    }

    if (replay.rows_.empty()) {
        return std::nullopt;
    }
    return replay;
}

const TelemetryRow& TelemetryReplay::rowForTime(double elapsed_s) const {
    double t = lapDuration() > 0.0 ? std::fmod(elapsed_s, lapDuration()) : 0.0;

    size_t best = 0;
    for (size_t i = 0; i < rows_.size(); ++i) {
        if (rows_[i].time_s <= t) {
            best = i;
        } else {
            break;
        }
    }
    return rows_[best];
}

} // namespace securecan