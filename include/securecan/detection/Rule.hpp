#pragma once

#include <vector>

#include <securecan/bus/Message.hpp>
#include <securecan/detection/Alert.hpp>

namespace securecan {

/// A detection rule sees every frame, in delivery order, and may append alerts.
///
/// Contract for implementers:
///  * Use only what a real receiver could know: id, dlc, data, timestamp.
///    Never read `Message::sender`.
///  * Timestamps are bus arrival times. In live (threaded) mode two frames can
///    be delivered slightly out of timestamp order; never assume monotonic
///    time, never divide by an unguarded time difference.
///  * Be cheap: this runs once per frame, under the detector's lock.
///  * Alert at most once per episode; the Detector adds a second line of
///    defence (per rule+ID cooldown) but rules should not rely on it.
class Rule {
public:
    virtual ~Rule() = default;

    /// Stable name of the rule group (alerts carry their own, finer names).
    [[nodiscard]] virtual const char* name() const noexcept = 0;

    virtual void on_message(const Message& msg, std::vector<Alert>& out) = 0;

    /// Forget all history; the next frame is treated as the first ever seen.
    virtual void reset() = 0;
};

}  // namespace securecan
