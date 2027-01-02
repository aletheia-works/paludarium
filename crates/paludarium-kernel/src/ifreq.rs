//! The requests of `ioctl` on a socket that ask of a network's devices, as
//! Linux's `dev_ioctl`, `dev_ifconf` and `devinet_ioctl` answer them: a
//! device by its name in a `struct ifreq`, what there is of it, its IPv4
//! addresses, and the list of every address. The network is that of the
//! namespace the socket was made in (`sock_net`).
use crate::inet::{SIOCGIFFLAGS, SIOCGIFINDEX, SIOCSIFFLAGS};
use crate::interface::Value4;
use crate::syscalls::Context;
use paludarium_host::FileHandle;
use paludarium_types::{Errno, GuestAddr};
use std::sync::Arc;

const SIOCGIFNAME: u64 = 0x8910;
const SIOCGIFCONF: u64 = 0x8912;
const SIOCGIFADDR: u64 = 0x8915;
const SIOCGIFDSTADDR: u64 = 0x8917;
const SIOCGIFBRDADDR: u64 = 0x8919;
const SIOCGIFNETMASK: u64 = 0x891b;
const SIOCGIFMETRIC: u64 = 0x891d;
const SIOCGIFMEM: u64 = 0x891f;
const SIOCGIFMTU: u64 = 0x8921;
const SIOCSIFMTU: u64 = 0x8922;
const SIOCGIFHWADDR: u64 = 0x8927;
const SIOCGIFSLAVE: u64 = 0x8929;
const SIOCGIFTXQLEN: u64 = 0x8942;
const SIOCGIFMAP: u64 = 0x8970;
const SIOCSIFADDR: u64 = 0x8916;
const SIOCSIFDSTADDR: u64 = 0x8918;
const SIOCSIFBRDADDR: u64 = 0x891a;
const SIOCSIFNETMASK: u64 = 0x891c;
const SIOCDIFADDR: u64 = 0x8936;
const AF_INET: u16 = 2;
const ENODEV: Errno = Errno(19);
const EADDRNOTAVAIL: Errno = Errno(99);
/// The sizes of a `struct ifreq` and of its name (`IFNAMSIZ`).
const REQUEST: usize = 40;
const NAME: usize = 16;

/// Answers `command` with `arg` where it is one of these and `file` a
/// socket of a network, and `None` otherwise.
pub(crate) fn ioctl(
    c: &mut Context<'_>,
    file: &Arc<dyn FileHandle>,
    command: u64,
    arg: u64,
) -> Option<Result<u64, Errno>> {
    if !matches!(
        command,
        SIOCGIFFLAGS
            | SIOCSIFFLAGS
            | SIOCGIFINDEX
            | SIOCGIFNAME
            | SIOCGIFCONF
            | SIOCGIFADDR
            | SIOCGIFDSTADDR
            | SIOCGIFBRDADDR
            | SIOCGIFNETMASK
            | SIOCGIFMETRIC
            | SIOCGIFMEM
            | SIOCGIFMTU
            | SIOCSIFMTU
            | SIOCGIFHWADDR
            | SIOCGIFSLAVE
            | SIOCGIFTXQLEN
            | SIOCGIFMAP
            | SIOCSIFADDR
            | SIOCSIFDSTADDR
            | SIOCSIFBRDADDR
            | SIOCSIFNETMASK
            | SIOCDIFADDR
    ) {
        return None;
    }
    let (network, of) = if let Some(socket) = crate::inet::of(file) {
        let of = if socket.is_v4() { Of::Ipv4 } else { Of::Ipv6 };
        (socket.network().clone(), of)
    } else if let Some(socket) = crate::netlink::of(file) {
        (socket.network().clone(), Of::Other)
    } else {
        let end = file
            .as_any()?
            .downcast_ref::<crate::sockets::SocketPairEnd>()?;
        (end.unix()?.network().cloned()?, Of::Other)
    };
    let now = c
        .host
        .clock(paludarium_host::ClockId::Monotonic)
        .unwrap_or(0);
    Some(if command == SIOCGIFCONF {
        list(c, &network, arg, now)
    } else if of == Of::Ipv6 && matches!(command, SIOCSIFADDR | SIOCDIFADDR | SIOCSIFDSTADDR) {
        set6(c, &network, command, arg, now)
    } else {
        ask(c, &network, of == Of::Ipv4, command, arg, now)
    })
}
/// The family of the socket a request is made on, where that matters.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Of {
    Ipv4,
    Ipv6,
    Other,
}
/// Whether the caller may change `network` (`ns_capable`).
fn administers(c: &Context<'_>, network: &crate::inet::Network) -> bool {
    const CAP_NET_ADMIN: u64 = 1 << 12;
    c.process
        .credentials
        .capable_in(CAP_NET_ADMIN, network.owner())
}
/// `SIOCSIFADDR` and `SIOCDIFADDR` of an IPv6 socket (`inet6_ioctl`), which
/// give a device an address or take it away: a `struct in6_ifreq` has the
/// address, the length of its prefix and the device's index. Its
/// `SIOCSIFDSTADDR` is for a tunnel's device, which there is none of.
fn set6(
    c: &mut Context<'_>,
    network: &Arc<crate::inet::Network>,
    command: u64,
    arg: u64,
    now: u64,
) -> Result<u64, Errno> {
    if command != SIOCSIFDSTADDR && !administers(c, network) {
        return Err(Errno::EPERM);
    }
    let mut ip = [0; 16];
    let mut rest = [0; 8];
    c.mem
        .read(GuestAddr(arg), &mut ip)
        .and_then(|()| c.mem.read(GuestAddr(arg.wrapping_add(16)), &mut rest))
        .map_err(|_| Errno::EFAULT)?;
    if command == SIOCSIFDSTADDR {
        return Err(ENODEV);
    }
    let [l0, l1, l2, l3, index @ ..] = rest;
    let (len, index) = (
        u32::from_le_bytes([l0, l1, l2, l3]),
        i32::from_le_bytes(index),
    );
    let add = command == SIOCSIFADDR;
    crate::netlink::set_address6(network, add, index, ip.into(), len, now)?;
    Ok(0)
}

/// A request of the device its `struct ifreq` names, which is read whole,
/// and written back whole where the request gives something.
fn ask(
    c: &mut Context<'_>,
    network: &Arc<crate::inet::Network>,
    inet: bool,
    command: u64,
    arg: u64,
    now: u64,
) -> Result<u64, Errno> {
    let mut request = [0; REQUEST];
    c.mem
        .read(GuestAddr(arg), &mut request)
        .map_err(|_| Errno::EFAULT)?;
    // Only an IPv6 socket has this one.
    if command == SIOCDIFADDR {
        return Err(Errno::ENOTTY);
    }
    if command == SIOCGIFNAME {
        // The name of the device `ifr_ifindex` names.
        let index = i32::from_le_bytes([request[16], request[17], request[18], request[19]]);
        let name = network
            .devices()
            .by_index(index)
            .map(|d| d.name.clone())
            .ok_or(ENODEV)?;
        request[..NAME].fill(0);
        request[..name.len()].copy_from_slice(&name);
    } else {
        request[NAME - 1] = 0;
        let (name, value) = request.split_at_mut(NAME);
        if matches!(
            command,
            SIOCSIFFLAGS | SIOCSIFADDR | SIOCSIFDSTADDR | SIOCSIFBRDADDR | SIOCSIFNETMASK
        ) {
            let admin = administers(c, network);
            set(network, inet, command, (name, value), admin, now)?;
            return Ok(0);
        }
        if command == SIOCSIFMTU {
            // `dev_ioctl` checks the capability before it looks the name
            // up.
            let admin = c
                .process
                .credentials
                .capable_in(CAP_NET_ADMIN, network.owner());
            if !admin {
                return Err(Errno::EPERM);
            }
            let mtu = i32::from_le_bytes([value[0], value[1], value[2], value[3]]);
            return set_mtu(network, name, mtu, now).map(|()| 0);
        }
        answer(network, inet, command, name, value, now)?;
    }
    c.mem
        .write(GuestAddr(arg), &request)
        .map_err(|_| Errno::EFAULT)?;
    Ok(0)
}

/// `SIOCSIFMTU` of the device `name` names, which netlink's listeners are
/// told of: a veth end's alone is taken, and `ENOTTY` is `lo`'s.
fn set_mtu(
    network: &Arc<crate::inet::Network>,
    name: &[u8],
    mtu: i32,
    now: u64,
) -> Result<(), Errno> {
    let device = network
        .devices()
        .by_name(label_of(name).1)
        .cloned()
        .ok_or(ENODEV)?;
    if device.veth.is_none() {
        return Err(Errno::ENOTTY);
    }
    let mut notices = Vec::new();
    let set = crate::netlink::veth_set_mtu(network, network, device.index, mtu, now, &mut notices);
    crate::netlink::notify_link(network, notices);
    set
}

/// The label that `name`, a `struct ifreq`'s, gives, and the name of its
/// device, which is what comes before a `:`.
fn label_of(name: &[u8]) -> (&[u8], &[u8]) {
    let label = name.split(|&b| b == 0).next().unwrap_or(name);
    (label, label.split(|&b| b == b':').next().unwrap_or(label))
}

/// Sets what `command` names of the device that `name` names to what `value`
/// holds: its flags ([`crate::inet::Network::interface`]), or its first
/// address of that label or what is of it. Of `SIOCSIFFLAGS` with a label,
/// an address goes where the flags are without `IFF_UP`.
fn set(
    network: &Arc<crate::inet::Network>,
    inet: bool,
    command: u64,
    (name, value): (&[u8], &[u8]),
    admin: bool,
    now: u64,
) -> Result<(), Errno> {
    const IFF_UP: u16 = 1;
    let (label, name) = label_of(name);
    let flags = u16::from_le_bytes([value[0], value[1]]);
    if command == SIOCSIFFLAGS && (!inet || label == name) {
        network.interface(name, command, flags, admin, now)?;
        return Ok(());
    }
    // Only AF_INET's own sockets are asked of an address (`inet_ioctl`).
    if !inet {
        return Err(Errno::ENOTTY);
    }
    if !admin {
        return Err(Errno::EPERM);
    }
    if command != SIOCSIFFLAGS && flags != AF_INET {
        return Err(Errno::EINVAL);
    }
    let device = network.devices().by_name(name).map(|d| d.index);
    let device = device.ok_or(ENODEV)?;
    let ip = core::net::Ipv4Addr::new(value[4], value[5], value[6], value[7]);
    let value = match command {
        SIOCSIFADDR => Value4::Local(ip),
        SIOCSIFBRDADDR => Value4::Broadcast(ip),
        SIOCSIFDSTADDR => Value4::Peer(ip),
        SIOCSIFNETMASK => Value4::Mask(ip),
        _ if flags & IFF_UP == 0 => Value4::Gone,
        _ => Value4::Kept,
    };
    crate::netlink::set_address4(network, device, label, value, now)
}

/// Puts what `command` asks of the device `name` names in `value`, the 24
/// bytes after the name, and leaves the rest of them.
fn answer(
    network: &Arc<crate::inet::Network>,
    inet: bool,
    command: u64,
    name: &[u8],
    value: &mut [u8],
    now: u64,
) -> Result<(), Errno> {
    let (label, device) = label_of(name);
    let address = matches!(
        command,
        SIOCGIFADDR | SIOCGIFDSTADDR | SIOCGIFBRDADDR | SIOCGIFNETMASK
    );
    // Only AF_INET's own sockets are asked of an address (`inet_ioctl`).
    if command == SIOCGIFMEM || address && !inet {
        return Err(Errno::ENOTTY);
    }
    if matches!(command, SIOCGIFFLAGS | SIOCGIFINDEX) {
        let found = network.interface(device, command, 0, false, now)?;
        let found = found.to_le_bytes();
        let size = if command == SIOCGIFFLAGS { 2 } else { 4 };
        value[..size].copy_from_slice(&found[..size]);
        return Ok(());
    }
    let device = network.devices().by_name(device).cloned().ok_or(ENODEV)?;
    match command {
        SIOCGIFMTU => value[..4].copy_from_slice(&crate::netlink::mtu(&device).to_le_bytes()),
        SIOCGIFTXQLEN => value[..4].copy_from_slice(&crate::netlink::TXQLEN.to_le_bytes()),
        SIOCGIFMETRIC => value[..4].fill(0),
        // `netif_get_mac_address`: the type of the link and its address.
        SIOCGIFHWADDR => {
            let (kind, mac) = crate::netlink::hardware_address(&device);
            value[..2].copy_from_slice(&kind.to_le_bytes());
            value[2..8].copy_from_slice(&mac);
        }
        // `dev_getifmap`: no device here has memory, a port, an interrupt
        // or a DMA channel.
        SIOCGIFMAP => value[..21].fill(0),
        SIOCGIFSLAVE => return Err(Errno::EINVAL),
        _ => {
            let given = (value[..2] == AF_INET.to_le_bytes())
                .then(|| core::net::Ipv4Addr::new(value[4], value[5], value[6], value[7]));
            // What has run out of them has gone by now.
            crate::netlink::expire(network, now);
            let addresses = network.addresses();
            let of_label = || {
                addresses
                    .v4
                    .iter()
                    .filter(|a| a.index == device.index && a.label == label)
            };
            // The address of that label the request gives, or else the first.
            let found = of_label()
                .find(|a| given == Some(a.local))
                .or_else(|| of_label().next())
                .ok_or(EADDRNOTAVAIL)?;
            let ip = match command {
                SIOCGIFADDR => found.local,
                SIOCGIFDSTADDR => found.address,
                SIOCGIFBRDADDR => found.broadcast.unwrap_or(core::net::Ipv4Addr::UNSPECIFIED),
                _ => found.netmask(),
            };
            value[..16].copy_from_slice(&socket_address(ip));
        }
    }
    Ok(())
}

/// A `struct sockaddr_in` of `ip`, with no port.
fn socket_address(ip: core::net::Ipv4Addr) -> [u8; 16] {
    let mut raw = [0; 16];
    raw[..2].copy_from_slice(&AF_INET.to_le_bytes());
    raw[4..8].copy_from_slice(&ip.octets());
    raw
}

/// `SIOCGIFCONF`: the label and address of each IPv4 address, the devices
/// in the order they were made, as many as there is whole room for in the
/// `struct ifconf`'s buffer, and how much they take. Without a buffer it is
/// how much they all take.
fn list(
    c: &mut Context<'_>,
    network: &crate::inet::Network,
    arg: u64,
    now: u64,
) -> Result<u64, Errno> {
    let mut conf = [0; 16];
    c.mem
        .read(GuestAddr(arg), &mut conf)
        .map_err(|_| Errno::EFAULT)?;
    let [l0, l1, l2, l3, _, _, _, _, buffer @ ..] = conf;
    let room = i32::from_le_bytes([l0, l1, l2, l3]);
    let buffer = u64::from_le_bytes(buffer);
    crate::netlink::expire(network, now);
    let devices: Vec<i32> = network.devices().iter().map(|d| d.index).collect();
    let mut entries = Vec::new();
    {
        let addresses = network.addresses();
        for index in devices {
            for address in addresses.v4.iter().filter(|a| a.index == index) {
                let mut entry = [0; REQUEST];
                let label = &address.label[..address.label.len().min(NAME - 1)];
                entry[..label.len()].copy_from_slice(label);
                entry[NAME..][..16].copy_from_slice(&socket_address(address.local));
                entries.push(entry);
            }
        }
    }
    if buffer != 0 {
        entries.truncate(usize::try_from(room).unwrap_or(0) / REQUEST);
        for (i, entry) in entries.iter().enumerate() {
            let at = buffer.wrapping_add((i * REQUEST) as u64);
            c.mem
                .write(GuestAddr(at), entry)
                .map_err(|_| Errno::EFAULT)?;
        }
    }
    let taken = (entries.len() * REQUEST) as i32;
    c.mem
        .write(GuestAddr(arg), &taken.to_le_bytes())
        .map_err(|_| Errno::EFAULT)?;
    Ok(0)
}
