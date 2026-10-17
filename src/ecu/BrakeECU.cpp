#include <securecan/ecu/BrakeECU.hpp>

#include <securecan/bus/SignalCodec.hpp>

namespace securecan {

BrakeECU::BrakeECU(Bus& bus, const StateSource& source, std::chrono::microseconds tick_period)
    : ECU("BrakeECU", bus, node::BRAKE, tick_period), source_(source) {}

void BrakeECU::on_tick(TimestampUs now_us) {
    const VehicleState s = source_.at(static_cast<double>(now_us) * 1e-6);

    BrakeSignals sig;
    sig.pressure_bar = s.brake_pressure_bar;
    sig.brake_on = s.brake_on;
    sig.counter = counter_++;

    Message m = encode(sig);
    m.sender = node_id();
    bus_.publish(m);
}

}  // namespace securecan
