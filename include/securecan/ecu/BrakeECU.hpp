#pragma once

#include <chrono>
#include <cstdint>

#include <securecan/bus/MessageId.hpp>
#include <securecan/ecu/ECU.hpp>
#include <securecan/sim/StateSource.hpp>

namespace securecan {

/// Publishes BRAKE_STATUS (0x100): pressure and brake-on flag.
/// `source` must outlive this object.
class BrakeECU final : public ECU {
public:
    BrakeECU(Bus& bus, const StateSource& source,
             std::chrono::microseconds tick_period = tx_period::BRAKE_STATUS);
    ~BrakeECU() override { stop(); }

protected:
    void on_tick(TimestampUs now_us) override;

private:
    const StateSource& source_;
    std::uint8_t counter_ = 0;
};

}  // namespace securecan
