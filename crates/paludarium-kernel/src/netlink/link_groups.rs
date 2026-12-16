//! `RTM_GETMULTICAST` of `AF_PACKET`, which Linux master has and v7.0 has
//! not (`dev_mc_dump`): the link-layer multicast addresses of the devices,
//! which `/proc/net/dev_mcast` lists too.

use super::{
    AF_PACKET, ENODEV, IFA_FLAGS, IFA_MAX, IFA_MC_USERS, IFA_MULTICAST, IFA_TARGET_NETNSID,
    NLM_F_DUMP_FILTERED, NLM_F_MULTI, Nla, Policy, RTM_GETMULTICAST, Target, attribute, extack,
    message, parse_policy, s32_value, with_address_netnsid,
};
use crate::inet::Network;
use paludarium_types::Errno;

/// The scope of an address of the link alone (`RT_SCOPE_LINK`).
const RT_SCOPE_LINK: u8 = 253;
/// The dump's one attribute, and no other.
const POLICY: Policy = Policy {
    max: IFA_MAX,
    // A dump with no old users checks every attribute in full.
    strict_start: 1,
    of: |kind| match kind {
        IFA_TARGET_NETNSID => Nla::S32,
        _ => Nla::Unspec(0),
    },
};

/// The addresses of each device, by index, or of the one the request names,
/// in the order they came, each with its users and no flag, as none is
/// global here ([`crate::multicast::Links`]). The request is checked
/// whether or not the socket checks strictly. A device it names marks the
/// messages and, in `answer`, the dump's end `NLM_F_DUMP_FILTERED`, also
/// where there is none (`ENODEV`); a namespace it names shows its devices,
/// each message with its ID first.
pub(super) fn dump(
    network: &Network,
    payload: &[u8],
    reply: (u32, u32),
    answer: &mut u16,
    target: Target<'_>,
) -> Result<Vec<Vec<u8>>, Errno> {
    let refuse = |error, why| Err(extack::message(error, why));
    let Some((header, attributes)) = payload.split_at_checked(8) else {
        return refuse(Errno::EINVAL, "Invalid header for multicast dump request");
    };
    if header[1..4] != [0; 3] {
        return refuse(Errno::EINVAL, "Invalid values in multicast dump header");
    }
    // The policy leaves no attribute but the namespace's ID, the last of
    // which counts.
    let named = parse_policy(attributes, &POLICY, true)?
        .last()
        .map(|&(_, value)| s32_value(value));
    let other = match named.map(target) {
        Some(Err(e)) => return refuse(e, "Invalid target network namespace id"),
        found => found.and_then(Result::ok),
    };
    let shown = other.as_deref().unwrap_or(network);
    let only = u32::from_le_bytes([header[4], header[5], header[6], header[7]]);
    let mut flags = NLM_F_MULTI;
    if only != 0 {
        *answer |= NLM_F_DUMP_FILTERED;
        flags |= NLM_F_DUMP_FILTERED;
        if !shown.has_device(only) {
            return Err(ENODEV);
        }
    }
    shown.sync6();
    let devices = shown.devices();
    let mut asked: Vec<_> = devices
        .iter()
        .filter(|d| only == 0 || d.index.unsigned_abs() == only)
        .collect();
    asked.sort_by_key(|d| d.index);
    let mut messages = Vec::new();
    for device in asked {
        for &(address, users) in device.links.listed() {
            let entry = entry(device.index, address, users, flags, reply);
            messages.push(match named {
                Some(id) => with_address_netnsid(entry, id),
                None => entry,
            });
        }
    }
    Ok(messages)
}
/// The message of one address of the device of `index`.
fn entry(index: i32, address: [u8; 6], users: u32, flags: u16, (seq, port): (u32, u32)) -> Vec<u8> {
    let mut body = vec![AF_PACKET, 0, 0, RT_SCOPE_LINK];
    body.extend_from_slice(&index.to_le_bytes());
    attribute(&mut body, IFA_MULTICAST, &address);
    attribute(&mut body, IFA_MC_USERS, &users.to_le_bytes());
    attribute(&mut body, IFA_FLAGS, &0u32.to_le_bytes());
    message(RTM_GETMULTICAST, flags, seq, port, &body)
}

#[cfg(test)]
mod tests {
    use super::super::{EOPNOTSUPP, Header};
    use super::*;
    use std::sync::Arc;

    /// A namespace with `lo`, and, in another order than their indexes', a
    /// device of 1001 and one of 1000.
    fn network() -> Arc<Network> {
        let network = Arc::new(Network::isolated(crate::users::first()));
        for index in [1001, 1000] {
            let name = format!("v{index}").into_bytes();
            let address = [2, 0, 0, 0, 0, index as u8];
            network.devices().add(
                crate::netdev::Device::veth(index, name, address, 1500, Default::default()),
                true,
            );
        }
        network
    }
    fn join(network: &Network, index: i32, group: [u8; 4]) {
        network.change_group4(index, group.into(), true, 0);
    }
    /// A request of the device of `index`, with `attributes`.
    fn request(index: u32, attributes: &[(u16, &[u8])]) -> Vec<u8> {
        let mut payload = vec![AF_PACKET, 0, 0, 0];
        payload.extend_from_slice(&index.to_le_bytes());
        for &(kind, value) in attributes {
            attribute(&mut payload, kind, value);
        }
        payload
    }
    fn none(_: i32) -> Result<Arc<Network>, Errno> {
        Err(Errno::EINVAL)
    }
    /// The message of `address` on the device of `index`, with `users`.
    fn expected(flags: u16, index: u32, id: Option<i32>, address: [u8; 6], users: u32) -> Vec<u8> {
        let mut body = vec![17, 0, 0, 253];
        body.extend_from_slice(&index.to_le_bytes());
        if let Some(id) = id {
            body.extend_from_slice(&[8, 0, 10, 0]);
            body.extend_from_slice(&id.to_le_bytes());
        }
        body.extend_from_slice(&[10, 0, 7, 0]);
        body.extend_from_slice(&address);
        body.extend_from_slice(&[0, 0, 8, 0, 12, 0]);
        body.extend_from_slice(&users.to_le_bytes());
        body.extend_from_slice(&[8, 0, 8, 0]);
        body.extend_from_slice(&0u32.to_le_bytes());
        message(58, flags, 3, 7, &body)
    }

    #[test]
    fn the_dump_gives_each_devices_addresses_by_index() {
        let network = network();
        join(&network, 1001, [224, 1, 2, 3]);
        join(&network, 1000, [224, 5, 5, 5]);
        // Two groups of one address, which 239.129.2.3's 23 bits are too.
        join(&network, 1000, [224, 1, 2, 3]);
        join(&network, 1000, [239, 129, 2, 3]);
        let mut answer = 0;
        let all = dump(&network, &request(0, &[]), (3, 7), &mut answer, &none).unwrap();
        let of = |index: u32| -> Vec<Vec<u8>> {
            let lists = network.devices();
            let device = lists.iter().find(|d| d.index.unsigned_abs() == index);
            let listed = device.unwrap().links.listed().to_vec();
            listed
                .into_iter()
                .map(|(address, users)| expected(2, index, None, address, users))
                .collect()
        };
        assert_eq!((&all, answer), (&[of(1000), of(1001)].concat(), 0));
        let both = expected(2, 1000, None, [1, 0, 0x5e, 1, 2, 3], 2);
        assert!(all.contains(&both));
        // One device's are marked, and none of lo's is no error.
        let one = dump(&network, &request(1001, &[]), (3, 7), &mut answer, &none).unwrap();
        assert!(!one.is_empty());
        for message in &one {
            assert_eq!(Header::read(message).flags, 0x22);
            assert_eq!(&message[20..24], &1001u32.to_le_bytes());
        }
        assert_eq!((one.len(), answer), (of(1001).len(), 0x20));
        let lo = dump(&network, &request(1, &[]), (3, 7), &mut answer, &none);
        assert_eq!(lo, Ok(Vec::new()));
    }

    #[test]
    fn the_request_is_checked_in_full() {
        let network = network();
        let told = |payload: &[u8]| {
            extack::begin();
            let mut answer = 0;
            let error = dump(&network, payload, (3, 7), &mut answer, &none).err();
            let said = extack::attributes(&extack::take(), payload, 0, 22);
            (error, String::from_utf8_lossy(&said).into_owned(), answer)
        };
        let refused = |payload: &[u8], why: &str| {
            let (error, said, answer) = told(payload);
            assert_eq!((error, answer), (Some(Errno::EINVAL), 0), "{why}");
            assert!(said.contains(why), "{said:?} for {why}");
        };
        refused(
            &[AF_PACKET, 0, 0, 0],
            "Invalid header for multicast dump request",
        );
        for at in 1..4 {
            let mut set = request(9, &[]);
            set[at] = 1;
            refused(&set, "Invalid values in multicast dump header");
        }
        // Another attribute, one past the last, and bytes left over.
        refused(
            &request(0, &[(IFA_MULTICAST, &[0; 6])]),
            "Unsupported attribute",
        );
        refused(&request(0, &[(13, &[0; 4])]), "Unknown attribute type");
        let mut over = request(0, &[]);
        over.extend_from_slice(&[0; 2]);
        refused(&over, "bytes leftover after parsing attributes");
        // A namespace there is not comes before the device, which marks the
        // dump though there is none.
        let id = 4i32.to_le_bytes();
        refused(
            &request(9, &[(IFA_TARGET_NETNSID, &id)]),
            "Invalid target network namespace id",
        );
        assert_eq!(told(&request(9, &[])), (Some(ENODEV), String::new(), 0x20));
    }

    #[test]
    fn another_namespaces_come_with_its_id() {
        let (this, other) = (network(), network());
        join(&other, 1000, [224, 5, 5, 5]);
        let find = |id: i32| {
            if id == 4 {
                Ok(Arc::clone(&other))
            } else {
                Err(EOPNOTSUPP)
            }
        };
        let id = 4i32.to_le_bytes();
        let asked = request(1000, &[(IFA_TARGET_NETNSID, &id)]);
        let shown = dump(&this, &asked, (3, 7), &mut 0, &find).unwrap();
        let address = [1, 0, 0x5e, 5, 5, 5];
        assert!(shown.contains(&expected(0x22, 1000, Some(4), address, 1)));
    }
}
