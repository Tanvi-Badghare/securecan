#include <securecan/ecu/SteeringECU.hpp>
#include <securecan/bus/SignalCodec.hpp>

namespace securecan {

SteeringECU::SteeringECU(
    Bus& bus,
    const StateSource& source,
    std::chrono::microseconds tick_period
) : ECU("SteeringECU", bus, node::STEERING, tick_period),
    source_(source) {}

void SteeringECU::on_tick(TimestampUs now_us) {
    const VehicleState state = source_.at(static_cast<double>(now_us) * 1e-6);

    SteeringSignals signals;
    signals.angle_deg = state.steering_deg;
    signals.counter = counter_++;

    Message message = encode(signals);
    message.sender = node_id();

    bus_.publish(message);
}

} // namespace securecan