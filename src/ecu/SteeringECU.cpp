#include <securecan/ecu/SteeringECU.hpp>

#include <securecan/bus/SignalCodec.hpp>

namespace securecan {

SteeringECU::SteeringECU(Bus& bus, const StateSource& source, std::chrono::microseconds tick_period)
    : ECU("SteeringECU", bus, node::STEERING, tick_period), source_(source) {}

void SteeringECU::on_tick(TimestampUs now_us) {
    const VehicleState s = source_.at(static_cast<double>(now_us) * 1e-6);

    SteeringSignals sig;
    sig.angle_deg = s.steering_deg;
    sig.counter = counter_++;

    Message m = encode(sig);
    m.sender = node_id();
    send(m);
}

}  // namespace securecan
