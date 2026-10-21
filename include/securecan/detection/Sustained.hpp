#pragma once

#include <securecan/bus/Message.hpp>

namespace securecan {

/// Debounce for "this condition has held for at least N microseconds".
///
/// Feed it the condition each time you evaluate. It returns true exactly ONCE
/// per episode, at the first update where the condition has been continuously
/// true for at least `min_duration_us`; it re-arms as soon as the condition is
/// false. This is what lets a rule tolerate legitimate brief events (a driver
/// overlapping throttle and brake for 100 ms) while still catching sustained ones.
///
/// "Continuously" is judged only across update() calls: if you may not be
/// called for a while (data went stale), call update(false, t) yourself.
class Sustained {
public:
    explicit Sustained(TimestampUs min_duration_us = 0) : min_us_(min_duration_us) {}

    bool update(bool condition, TimestampUs t_us) {
        if (!condition) {
            active_ = false;
            fired_ = false;
            return false;
        }
        if (!active_) {
            active_ = true;
            fired_ = false;
            since_us_ = t_us;
        }
        if (!fired_ && t_us >= since_us_ && t_us - since_us_ >= min_us_) {
            fired_ = true;
            return true;
        }
        return false;
    }

    void reset() {
        active_ = false;
        fired_ = false;
        since_us_ = 0;
    }

    [[nodiscard]] bool active() const noexcept { return active_; }
    [[nodiscard]] TimestampUs since_us() const noexcept { return since_us_; }
    [[nodiscard]] TimestampUs min_duration_us() const noexcept { return min_us_; }

private:
    TimestampUs min_us_;
    bool active_ = false;
    bool fired_ = false;
    TimestampUs since_us_ = 0;
};

}  // namespace securecan
