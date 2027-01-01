//! The requests of `ioctl` on a socket that ask of a network's devices, as
//! Linux's `dev_ioctl`, `dev_ifconf` and `devinet_ioctl` answer them: a
//! device by its name in a `struct ifreq`, what there is of it, its IPv4
//! addresses, and the list of every address. The network is that of the
//! namespace the socket was made in (`sock_net`).
use crate::inet::{SIOCGIFFLAGS, SIOCGIFINDEX, SIOCSIFFLAGS};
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
    ) {
        return None;
    }
    let (network, inet) = if let Some(socket) = crate::inet::of(file) {
        (socket.network().clone(), socket.is_v4())
    } else if let Some(socket) = crate::netlink::of(file) {
        (socket.network().clone(), false)
    } else {
        let end = file
            .as_any()?
            .downcast_ref::<crate::sockets::SocketPairEnd>()?;
        (end.unix()?.network().cloned()?, false)
    };
    let now = c
        .host
        .clock(paludarium_host::ClockId::Monotonic)
        .unwrap_or(0);
    Some(if command == SIOCGIFCONF {
        list(c, &network, arg, now)
    } else {
        ask(c, &network, inet, command, arg, now)
    })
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
    const CAP_NET_ADMIN: u64 = 1 << 12;
    let mut request = [0; REQUEST];
    c.mem
        .read(GuestAddr(arg), &mut request)
        .map_err(|_| Errno::EFAULT)?;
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
        if command == SIOCSIFFLAGS {
            let admin = c
                .process
                .credentials
                .capable_in(CAP_NET_ADMIN, network.owner());
            let flags = u16::from_le_bytes([value[0], value[1]]);
            network.interface(name, command, flags, admin, now)?;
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

/// The name of a device in `name`, an `ifr_name`: to its NUL, and without
/// a `:` and what follows it, which make the label of an address.
fn device_name(name: &[u8]) -> &[u8] {
    let label = name.split(|&b| b == 0).next().unwrap_or(name);
    label.split(|&b| b == b':').next().unwrap_or(label)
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
        .by_name(device_name(name))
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
    let label = name.split(|&b| b == 0).next().unwrap_or(name);
    let device = device_name(name);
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
