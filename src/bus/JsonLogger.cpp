#include <securecan/bus/JsonLogger.hpp>

#include <cstdio>
#include <stdexcept>

#include <securecan/bus/MessageId.hpp>
#include <securecan/bus/SignalCodec.hpp>

namespace securecan {

namespace {

std::string hex_bytes(const Message& m) {
    static const char* kDigits = "0123456789ABCDEF";
    std::string out;
    const std::size_t n = m.dlc <= kMaxDlc ? m.dlc : kMaxDlc;
    for (std::size_t i = 0; i < n; ++i) {
        if (i != 0) out += ' ';
        out += kDigits[m.data[i] >> 4];
        out += kDigits[m.data[i] & 0x0F];
    }
    return out;
}

std::string signals_json(const Message& m) {
    char buf[200];
    if (const auto e = decode_engine(m)) {
        std::snprintf(buf, sizeof buf,
                      "{\"rpm\":%.0f,\"throttle_pct\":%.1f,\"speed_kph\":%.2f,"
                      "\"gear\":%u,\"counter\":%u}",
                      e->rpm, e->throttle_pct, e->speed_kph, static_cast<unsigned>(e->gear),
                      static_cast<unsigned>(e->counter));
        return buf;
    }
    if (const auto b = decode_brake(m)) {
        std::snprintf(buf, sizeof buf,
                      "{\"pressure_bar\":%.1f,\"brake_on\":%s,\"counter\":%u}", b->pressure_bar,
                      b->brake_on ? "true" : "false", static_cast<unsigned>(b->counter));
        return buf;
    }
    if (const auto s = decode_steering(m)) {
        std::snprintf(buf, sizeof buf, "{\"angle_deg\":%.1f,\"counter\":%u}", s->angle_deg,
                      static_cast<unsigned>(s->counter));
        return buf;
    }
    return "null";
}

}  // namespace

std::string JsonLogger::format(const Message& m) {
    char head[160];
    std::snprintf(head, sizeof head,
                  "{\"t_us\":%llu,\"id\":\"0x%03X\",\"name\":\"%s\",\"sender\":%u,\"dlc\":%u,",
                  static_cast<unsigned long long>(m.timestamp_us), static_cast<unsigned>(m.id),
                  name_of(m.id), static_cast<unsigned>(m.sender), static_cast<unsigned>(m.dlc));
    std::string line = head;
    line += "\"data\":\"" + hex_bytes(m) + "\",";
    line += "\"signals\":" + signals_json(m);
    if (m.auth) {
        static const char* kDigits = "0123456789ABCDEF";
        std::string mac;
        for (const std::uint8_t b : m.auth->mac) {
            mac += kDigits[b >> 4];
            mac += kDigits[b & 0x0F];
        }
        char tag[96];
        std::snprintf(tag, sizeof tag, ",\"auth\":{\"counter\":%u,\"mac\":\"%s\"}",
                      static_cast<unsigned>(m.auth->counter), mac.c_str());
        line += tag;
    }
    line += "}";
    return line;
}

JsonLogger::JsonLogger(Bus& bus, const std::string& path) : bus_(bus), out_(path) {
    if (!out_.is_open()) {
        throw std::runtime_error("JsonLogger: cannot open " + path);
    }
    subscription_ = bus_.subscribe([this](const Message& m) { write(m); });
}

JsonLogger::~JsonLogger() {
    bus_.unsubscribe(subscription_);
    out_.flush();
}

void JsonLogger::write(const Message& m) {
    const std::string line = format(m);
    std::lock_guard<std::mutex> lock(mutex_);
    out_ << line << '\n';
    ++lines_;
}

void JsonLogger::flush() {
    std::lock_guard<std::mutex> lock(mutex_);
    out_.flush();
}

std::uint64_t JsonLogger::lines_written() const {
    std::lock_guard<std::mutex> lock(mutex_);
    return lines_;
}

}  // namespace securecan
