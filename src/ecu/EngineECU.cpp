#include <securecan/ecu/EngineECU.hpp>

#include <securecan/bus/SignalCodec.hpp>

namespace securecan {

EngineECU::EngineECU(Bus& bus, const StateSource& source, std::chrono::microseconds tick_period)
    : ECU("EngineECU", bus, node::ENGINE, tick_period), source_(source) {}

void EngineECU::on_tick(TimestampUs now_us) {
    const VehicleState s = source_.at(static_cast<double>(now_us) * 1e-6);

    EngineSignals sig;
    sig.rpm = s.rpm;
    sig.throttle_pct = s.throttle_pct;
    sig.speed_kph = s.speed_kph;
    sig.gear = static_cast<std::uint8_t>(s.gear < 0 ? 0 : s.gear);
    sig.counter = counter_++;

    Message m = encode(sig);
    m.sender = node_id();
    send(m);  // signs if a signer is set; the bus stamps the timestamp
}

}  // namespace securecan
