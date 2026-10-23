#pragma once

#include <cstdint>
#include <optional>
#include <vector>

#include <securecan/bus/Message.hpp>

namespace securecan {

/// A data frame together with its security trailer, as one value.
///
/// On the bus a secured frame is just a Message whose `auth` field is set
/// (see Message.hpp). SecureFrame is the type-safe form the Authenticator
/// works with: `frame.auth` is always empty here and the trailer lives in
/// `tag`, so "signed" cannot be confused with "unsigned" by accident.
struct SecureFrame {
    Message frame;  ///< id, dlc, data, timestamp, sender; `auth` is empty
    AuthTag tag;

    /// Splits a bus message into frame + trailer. Empty if it has no trailer.
    [[nodiscard]] static std::optional<SecureFrame> from_message(const Message& m);

    /// The bus form: `frame` with `tag` attached.
    [[nodiscard]] Message to_message() const;

    /// Exactly the bytes the MAC covers (also documented in docs/security_design.md):
    ///
    ///   [0]       version, 0x01
    ///   [1..4]    CAN ID, little-endian
    ///   [5]       DLC
    ///   [6..6+n)  the first DLC data bytes
    ///   [..+4)    freshness counter, little-endian
    ///
    /// Covering the ID stops a valid MAC being moved onto a different signal; covering
    /// the DLC stops truncation; covering the counter ties the tag to one moment.
    /// Timestamp and sender are NOT covered: the bus assigns the first, and the
    /// second does not exist on a real wire.
    [[nodiscard]] static std::vector<std::uint8_t> mac_input(const Message& frame,
                                                             std::uint32_t counter);
    [[nodiscard]] std::vector<std::uint8_t> mac_input() const {
        return mac_input(frame, tag.counter);
    }
};

}  // namespace securecan
