//! The patched zbus 5 (vendor/zbus/PASSAUTH.md): a message with a header field nobody knows must not end the connection
//! (RUSTSEC-2026-0724). Goes away together with that copy.

use zbus5::zvariant::{Endian, serialized::Context, serialized::Data};
use zbus5::{Message, message::Type};

/// A signal with one more header field: `code`, and a variant of type `kind` with the bytes `value`.
fn with_field(code: u8, kind: u8, value: &[u8]) -> Vec<u8> {
    let message = Message::signal("/org/example", "org.example.Test", "Hello")
        .unwrap()
        .build(&())
        .unwrap();
    let mut bytes = message.data().to_vec();
    let length = |b: &[u8]| u32::from_ne_bytes(b[12..16].try_into().unwrap());
    // The fields end where their length says; the next one starts at a multiple of 8.
    let end = 16 + length(&bytes) as usize;
    bytes.truncate(end);
    bytes.resize(end.next_multiple_of(8), 0);
    bytes.extend([code, 1, kind, 0]);
    bytes.extend(value);
    let fields = (bytes.len() - 16) as u32;
    bytes[12..16].copy_from_slice(&fields.to_ne_bytes());
    bytes.resize(bytes.len().next_multiple_of(8), 0);
    bytes
}

fn read(bytes: Vec<u8>) -> zbus5::Result<Message> {
    let endian = if cfg!(target_endian = "big") {
        Endian::Big
    } else {
        Endian::Little
    };
    // SAFETY: only made and read here, as a received message is.
    unsafe { Message::from_bytes(Data::new(bytes, Context::new_dbus(endian, 0))) }
}

#[test]
fn an_unknown_header_field_is_skipped() {
    let text = [&4u32.to_ne_bytes()[..], b"what\0"].concat();
    // A file descriptor that doesn't exist: skipped without being looked up.
    let descriptor = 99u32.to_ne_bytes();
    for (kind, value) in [(b's', &text[..]), (b'u', &descriptor[..])] {
        for code in [10, 42, 255] {
            let message = read(with_field(code, kind, value))
                .unwrap_or_else(|e| panic!("code {code}, type {}: {e}", kind as char));
            let header = message.header();
            assert_eq!(header.message_type(), Type::Signal);
            assert_eq!(header.member().unwrap().as_str(), "Hello");
        }
    }
}

#[test]
fn the_code_0_stays_an_error() {
    assert!(read(with_field(0, b'u', &1u32.to_ne_bytes())).is_err());
}

/// What can't be read at all is dropped, and the connection goes on: an unknown field that names a file descriptor which
/// didn't come with the message, and the code 0.
#[test]
fn a_message_that_cannot_be_read_does_not_end_the_connection() {
    use futures_util::StreamExt;
    use std::io::Write;
    use std::os::unix::net::UnixStream;

    let (mut sender, receiver) = UnixStream::pair().unwrap();
    let descriptor = 99u32.to_ne_bytes();
    async_io::block_on(async {
        let connection = zbus5::connection::Builder::authenticated_socket(
            async_io::Async::new(receiver).unwrap(),
            zbus5::Guid::generate(),
        )
        .unwrap()
        .p2p()
        .build()
        .await
        .unwrap();
        let mut messages = zbus5::MessageStream::from(&connection);
        for bad in [
            with_field(42, b'h', &descriptor),
            with_field(0, b'u', &descriptor),
        ] {
            assert!(read(bad.clone()).is_err());
            sender.write_all(&bad).unwrap();
        }
        sender
            .write_all(&with_field(42, b'u', &descriptor))
            .unwrap();
        let message = messages.next().await.unwrap().unwrap();
        assert_eq!(message.header().member().unwrap().as_str(), "Hello");
    });
}
