#include <securecan/detection/Alert.hpp>

#include <cstdio>

namespace securecan {

namespace {

std::string escape(const std::string& s) {
    std::string out;
    out.reserve(s.size());
    for (const char c : s) {
        switch (c) {
            case '"': out += "\\\""; break;
            case '\\': out += "\\\\"; break;
            case '\n': out += "\\n"; break;
            case '\r': out += "\\r"; break;
            case '\t': out += "\\t"; break;
            default:
                if (static_cast<unsigned char>(c) < 0x20) {
                    char buf[8];
                    std::snprintf(buf, sizeof buf, "\\u%04x", static_cast<unsigned>(c));
                    out += buf;
                } else {
                    out += c;
                }
        }
    }
    return out;
}

}  // namespace

std::string to_json(const Alert& a) {
    char id[16];
    std::snprintf(id, sizeof id, "0x%03X", static_cast<unsigned>(a.id));
    std::string out = "{\"t_us\":" + std::to_string(a.t_us);
    out += ",\"rule\":\"" + escape(a.rule) + "\"";
    out += ",\"severity\":\"" + std::string(to_string(a.severity)) + "\"";
    out += ",\"id\":\"" + std::string(id) + "\"";
    out += ",\"detail\":\"" + escape(a.detail) + "\"}";
    return out;
}

}  // namespace securecan
