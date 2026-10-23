#include <securecan/security/SecureReceiver.hpp>

#include <stdexcept>
#include <utility>

namespace securecan {

SecureReceiver::SecureReceiver(Bus& bus, std::shared_ptr<Authenticator> verifier,
                               ReceiverConfig config)
    : bus_(bus), verifier_(std::move(verifier)), config_(config) {
    if (!verifier_) throw std::invalid_argument("SecureReceiver: verifier must not be null");
    subscription_ = bus_.subscribe([this](const Message& m) { on_message(m); });
}

SecureReceiver::~SecureReceiver() { bus_.unsubscribe(subscription_); }

void SecureReceiver::on_message(const Message& m) {
    // Only id, dlc, data, auth and the bus timestamp are used for the verdict.
    // `m.sender` is copied into the Decision for the harness and nothing else.
    const Verdict v = verifier_->verify(m);

    const bool unsigned_but_allowed = v == Verdict::Unsigned && !config_.require_auth;
    if (v == Verdict::Accepted || unsigned_but_allowed) {
        if (unsigned_but_allowed) {
            ++passed_unsigned_;
        } else {
            ++accepted_;
        }
        if (observer_) observer_(Decision{m.timestamp_us, m.id, v, m.sender});
        if (sink_) sink_(m);
    } else {
        ++rejected_;
        if (observer_) observer_(Decision{m.timestamp_us, m.id, v, m.sender});
    }
}

}  // namespace securecan
