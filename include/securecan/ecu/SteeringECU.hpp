#pragma once

#include <chrono>
#include <cstdint>
#include <optional>

#include <securecan/bus/MessageId.hpp>
#include <securecan/ecu/ECU.hpp>
#include <securecan/sim/StateSource.hpp>

namespace securecan {

/// Publishes STEERING_STATUS (0x120): steering-wheel angle, positive = left.
/// The StateSource must outlive this object.
class SteeringECU final : public ECU {
public:
    SteeringECU(
        Bus& bus,
        const StateSource& source,
        std::chrono::microseconds tick_period = tx_period::STEERING_STATUS
    );

    ~SteeringECU() override {
        stop();
    }

protected:
    void on_tick(TimestampUs now_us) override;

private:
    const StateSource& source_;
    std::uint8_t counter_{0};
};

} // namespace securecan