#pragma once

#include <cstdint>
#include <string>

#include <securecan/bus/Message.hpp>

namespace securecan {

enum class Severity : std::uint8_t {
    Info = 0,      ///< unusual, probably benign
    Warning = 1,   ///< suspicious: could be unusual driving, could be an attack
    Critical = 2   ///< physically impossible or structurally invalid: treat as hostile
};

[[nodiscard]] constexpr const char* to_string(Severity s) noexcept {
    switch (s) {
        case Severity::Info: return "info";
        case Severity::Warning: return "warning";
        case Severity::Critical: return "critical";
    }
    return "unknown";
}

/// One finding. Deliberately contains no sender information: a real receiver
/// cannot know who transmitted a frame, so detection must not depend on it.
struct Alert {
    TimestampUs t_us = 0;                 ///< bus timestamp of the frame that triggered it
    std::string rule;                     ///< stable machine-readable name, e.g. "speed_slew"
    Severity severity = Severity::Warning;
    std::uint32_t id = 0;                 ///< CAN ID of the triggering frame
    std::string detail;                   ///< human-readable numbers behind the decision
};

/// One JSON object, no trailing newline. Strings are escaped.
/// Example: {"t_us":6100000,"rule":"speed_slew","severity":"critical","id":"0x110","detail":"..."}
[[nodiscard]] std::string to_json(const Alert& alert);

}  // namespace securecan
