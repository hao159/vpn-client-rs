//! Test and fuzz support, not a stable API: fixed-key builders shared by the unit tests and
//! the fuzz entry points in [`fuzz`], and (for unit tests only) the known-answer and
//! gateway-capture fixtures.

mod builders;
#[cfg(test)]
mod fixtures;
pub mod fuzz;
#[cfg(test)]
pub(crate) mod in_flight;

pub(crate) use builders::*;
#[cfg(test)]
pub(crate) use fixtures::*;

/// Whether a scripted peer's receive error only says that the client's socket has closed.
///
/// An ICMP port unreachable for an earlier datagram to that socket surfaces on the next
/// receive: as `ConnectionRefused` on a connected socket (macOS, Linux) and as
/// `ConnectionReset` on any UDP socket (Windows). A test that ends the client reaches this
/// state legitimately; any other receive error is a harness failure.
#[cfg(test)]
pub(crate) fn client_closed(e: &std::io::Error) -> bool {
    matches!(
        e.kind(),
        std::io::ErrorKind::ConnectionRefused | std::io::ErrorKind::ConnectionReset
    )
}

/// Decodes a hex string, ignoring ASCII whitespace; panics on bad input.
pub(crate) fn hex(s: &str) -> Vec<u8> {
    let digits: Vec<u8> = s.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    assert!(digits.len().is_multiple_of(2), "odd-length hex");
    digits
        .chunks(2)
        .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).expect("hex digit"))
        .collect()
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use tokio::net::UdpSocket;

    use super::client_closed;

    #[tokio::test]
    async fn a_datagram_to_a_closed_socket_reads_as_a_closed_client() {
        let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        peer.connect(client.local_addr().unwrap()).await.unwrap();
        drop(client);
        peer.send(b"after close").await.unwrap();
        let mut buf = [0u8; 16];
        let e = tokio::time::timeout(Duration::from_secs(5), peer.recv(&mut buf))
            .await
            .expect("the port unreachable surfaced")
            .unwrap_err();
        assert!(client_closed(&e), "{e:?}");
        assert!(!client_closed(&std::io::ErrorKind::InvalidData.into()));
    }
}
