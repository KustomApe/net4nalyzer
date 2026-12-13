//! Wake-on-LAN "magic packet" (`Support/WakeOnLAN.swift`): 6 × 0xFF followed by the target MAC
//! 16 times, broadcast over UDP.

use crate::net::LocalNetwork;
use std::net::UdpSocket;

/// The 102-byte magic packet for `mac` ("aa:bb:cc:dd:ee:ff"); `None` unless it is six hex bytes.
pub fn packet(mac: &str) -> Option<Vec<u8>> {
    let bytes: Vec<u8> = mac
        .split([':', '-'])
        .map(|p| u8::from_str_radix(p, 16).ok())
        .collect::<Option<_>>()?;
    if bytes.len() != 6 {
        return None;
    }
    let mut out = vec![0xFF; 6];
    for _ in 0..16 {
        out.extend_from_slice(&bytes);
    }
    Some(out)
}

/// The subnet's directed broadcast address, e.g. 192.0.2.255 for 192.0.2.2/24.
pub fn broadcast(ip: &str, mask: &str) -> Option<String> {
    crate::net::broadcast(ip, mask)
}

/// Sends the packet to each address on ports 9 and 7; true if at least one send went out.
/// Never blocks for long (UDP send only).
pub fn send(mac: &str, addresses: &[String]) -> bool {
    let (Some(payload), Ok(socket)) = (packet(mac), UdpSocket::bind("0.0.0.0:0")) else {
        return false;
    };
    let _ = socket.set_broadcast(true);
    let mut sent = false;
    for address in addresses {
        for port in [9u16, 7] {
            if socket
                .send_to(&payload, (address.as_str(), port))
                .is_ok_and(|n| n == payload.len())
            {
                sent = true;
            }
        }
    }
    sent
}

/// The addresses to broadcast to for a device last seen on `network`: its directed broadcast first,
/// then the limited broadcast 255.255.255.255.
pub fn targets(network: Option<&LocalNetwork>) -> Vec<String> {
    let mut targets = vec!["255.255.255.255".to_owned()];
    if let Some(b) = network.and_then(LocalNetwork::broadcast) {
        targets.insert(0, b);
    }
    targets
}

/// Wakes the device with `mac`, broadcasting on `network` (the one it was seen on) and 255.255.255.255.
pub fn wake(mac: &str, network: Option<&LocalNetwork>) -> bool {
    send(mac, &targets(network))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builds_the_magic_packet() {
        let p = packet("02:00:5e:00:53:01").unwrap();
        assert_eq!(p.len(), 102);
        assert_eq!(&p[..6], &[0xFF; 6]);
        assert!(
            p[6..]
                .chunks(6)
                .all(|c| c == [0x02, 0x00, 0x5e, 0x00, 0x53, 0x01])
        );
        assert_eq!(packet("02:00:5e:00:53"), None);
        assert_eq!(packet("zz:00:5e:00:53:01"), None);
        assert_eq!(packet("02-00-5E-00-53-01"), packet("02:00:5e:00:53:01"));
    }

    #[test]
    fn picks_broadcast_targets() {
        assert_eq!(
            broadcast("192.0.2.2", "255.255.255.0").as_deref(),
            Some("192.0.2.255")
        );
        let net = LocalNetwork {
            interface: "en0".into(),
            ip: "198.51.100.9".into(),
            netmask: "255.255.255.0".into(),
            gateway: None,
            is_wifi: false,
        };
        assert_eq!(
            targets(Some(&net)),
            vec!["198.51.100.255", "255.255.255.255"]
        );
        assert_eq!(targets(None), vec!["255.255.255.255"]);
    }

    #[test]
    fn sends_nothing_for_a_bad_mac() {
        assert!(!send("nope", &["127.0.0.1".to_owned()]));
    }
}
