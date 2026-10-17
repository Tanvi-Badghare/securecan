#pragma once

#include <chrono>
#include <cstdint>

#include <securecan/bus/MessageId.hpp>
#include <securecan/ecu/ECU.hpp>
#include <securecan/sim/StateSource.hpp>

namespace securecan {

/// Publishes ENGINE_STATUS (0x110): rpm, throttle, gear, speed.
/// Reads one slice of the shared VehicleState; it invents nothing itself.
///
/// `source` must outlive this object.
class EngineECU final : public ECU {
public:
    EngineECU(Bus& bus, const StateSource& source,
              std::chrono::microseconds tick_period = tx_period::ENGINE_STATUS);
    ~EngineECU() override { stop(); }

protected:
    void on_tick(TimestampUs now_us) override;

private:
    const StateSource& source_;
    std::uint8_t counter_ = 0;  // touched only by the tick thread / tick_once caller
};

}  // namespace securecan
