#include <securecan/security/SecureFrame.hpp>

namespace securecan {

std::optional<SecureFrame> SecureFrame::from_message(const Message& m) {
    if (!m.auth) return std::nullopt;
    SecureFrame f;
    f.frame = m;
    f.frame.auth.reset();
    f.tag = *m.auth;
    return f;
}

Message SecureFrame::to_message() const {
    Message m = frame;
    m.auth = tag;
    return m;
}

std::vector<std::uint8_t> SecureFrame::mac_input(const Message& frame, std::uint32_t counter) {
    const std::size_t n = frame.dlc <= kMaxDlc ? frame.dlc : kMaxDlc;
    std::vector<std::uint8_t> out;
    out.reserve(6 + n + 4);
    out.push_back(0x01);
    for (unsigned i = 0; i < 4; ++i) out.push_back(static_cast<std::uint8_t>(frame.id >> (8U * i)));
    out.push_back(frame.dlc);
    for (std::size_t i = 0; i < n; ++i) out.push_back(frame.data[i]);
    for (unsigned i = 0; i < 4; ++i) out.push_back(static_cast<std::uint8_t>(counter >> (8U * i)));
    return out;
}

}  // namespace securecan
