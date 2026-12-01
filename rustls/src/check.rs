use crate::common_state::CommonState;
use crate::enums::{AlertDescription, ContentType, HandshakeType};
use crate::error::{Error, InvalidMessage};
use crate::log::warn;
use crate::msgs::message::MessagePayload;

/// For a Message $m, and a HandshakePayload enum member $payload_type,
/// return Ok(payload) if $m is both a handshake message and one that
/// has the given $payload_type.  If not, return Err(rustls::Error) quoting
/// $handshake_type as the expected handshake type.
macro_rules! require_handshake_msg(
  ( $m:expr, $handshake_type:path, $payload_type:path ) => (
    match &$m.payload {
        MessagePayload::Handshake { parsed: $crate::msgs::handshake::HandshakeMessagePayload(
            $payload_type(hm),
        ), .. } => Ok(hm),
        payload => Err($crate::check::inappropriate_handshake_message(
            payload,
            &[$crate::ContentType::Handshake],
            &[$handshake_type]))
    }
  )
);

/// Like require_handshake_msg, but moves the payload out of $m.
macro_rules! require_handshake_msg_move(
  ( $m:expr, $handshake_type:path, $payload_type:path ) => (
    match $m.payload {
        MessagePayload::Handshake { parsed: $crate::msgs::handshake::HandshakeMessagePayload(
            $payload_type(hm),
        ), .. } => Ok(hm),
        payload =>
            Err($crate::check::inappropriate_handshake_message(
                &payload,
                &[$crate::ContentType::Handshake],
                &[$handshake_type]))
    }
  )
);

pub(crate) fn inappropriate_message(
    payload: &MessagePayload<'_>,
    content_types: &[ContentType],
) -> Error {
    warn!(
        "Received a {:?} message while expecting {content_types:?}",
        payload.content_type(),
    );
    Error::InappropriateMessage {
        expect_types: content_types.to_vec(),
        got_type: payload.content_type(),
    }
}

pub(crate) fn inappropriate_handshake_message(
    payload: &MessagePayload<'_>,
    content_types: &[ContentType],
    handshake_types: &[HandshakeType],
) -> Error {
    match payload {
        MessagePayload::Handshake { parsed, .. } => {
            let got_type = parsed.0.handshake_type();
            warn!("Received a {got_type:?} handshake message while expecting {handshake_types:?}",);
            Error::InappropriateHandshakeMessage {
                expect_types: handshake_types.to_vec(),
                got_type,
            }
        }
        payload => inappropriate_message(payload, content_types),
    }
}

/// A Finished whose verify_data is not the length the negotiated suite gives it cannot be decoded:
/// it is refused with `decode_error` (RFC 8446 section 6.2, RFC 5246 section 7.2.2) before its
/// value is compared, and only a Finished of the right length that differs is a `decrypt_error`.
pub(crate) fn finished_length(
    common: &mut CommonState,
    expected: usize,
    received: &[u8],
) -> Result<(), Error> {
    if received.len() == expected {
        return Ok(());
    }
    let why = match received.len() < expected {
        true => InvalidMessage::MissingData("Finished"),
        false => InvalidMessage::TrailingData("Finished"),
    };
    Err(common.send_fatal_alert(AlertDescription::DecodeError, why))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::common_state::Side;

    /// The plaintext record of a fatal decode_error alert (level 2, description 50).
    const DECODE_ERROR_ALERT: [u8; 7] = [0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x32];

    #[test]
    fn a_finished_of_the_wrong_length_is_a_decode_error() {
        for received in [&[][..], &[0u8; 11][..], &[0u8; 13][..], &[0u8; 48][..]] {
            let mut common = CommonState::new(Side::Server);
            let error = finished_length(&mut common, 12, received).unwrap_err();
            assert!(matches!(
                error,
                Error::InvalidMessage(
                    InvalidMessage::MissingData("Finished")
                        | InvalidMessage::TrailingData("Finished")
                )
            ));
            assert_eq!(common.sendable_tls.peek(), Some(&DECODE_ERROR_ALERT[..]));
        }
    }

    #[test]
    fn a_finished_of_the_right_length_goes_on_to_be_compared() {
        let mut common = CommonState::new(Side::Server);
        assert!(finished_length(&mut common, 32, &[0u8; 32]).is_ok());
        assert!(common.sendable_tls.is_empty());
    }
}
