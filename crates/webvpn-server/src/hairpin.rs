//! The relay's own addresses. A client that dials one of them means a socket another session bound on this relay,
//! so the connection is turned to that socket's loopback address, or over TCP on one of the host's public ports the IP
//! tunnel the host sends that port to. An address a socket reports is spelled as the public one its peer knows.

use std::collections::HashMap;
use std::future::Future;
use std::io::{Error, ErrorKind};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::ops::RangeInclusive;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, RwLock};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use webvpn_proto::ErrorCode;

use crate::egress::{embedded_v4, is_public};
use crate::policy::{Proto, Refusal, Session};

const KERNEL_IPV6: &str = "/proc/net/if_inet6";
const REREAD: Duration = Duration::from_secs(1);
/// Tries at a bind of port 0 whose record is refused.
const PORT_0_ATTEMPTS: usize = 3;

/// The relay's own addresses, the ports sessions hold on them, and the ports the host sends to IP tunnels.
pub(crate) struct Hairpin {
    given: Vec<IpAddr>,
    own: Arc<RwLock<Own>>,
    ports: Arc<Mutex<Ports>>,
    public: Vec<RangeInclusive<u16>>,
    // held for as long as the relay lives, see with_host_udp
    _host_udp: Vec<BoundPort>,
}

/// A port a session bound, on record until this is dropped.
pub(crate) struct BoundPort {
    ports: Arc<Mutex<Ports>>,
    lease: Lease,
}

/// A port one of the relay's carriers serves on, refused to every socket of a session until this is dropped.
pub(crate) struct CarrierPort {
    ports: Arc<Mutex<Ports>>,
    key: (Proto, u16),
}

/// The socket a route onto the relay's own address leads to. A route held across an await is checked with
/// [`Hairpin::is_live`] right before it is used, since that socket may have closed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Lease {
    proto: Proto,
    port: u16,
    owner: u64,
}

/// Where the bytes for a destination go.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Route {
    /// The destination itself, the IPv4 spelling of an own address on a public port, or the loopback address of a
    /// socket bound on this relay or of a program of the host.
    pub dial: SocketAddr,
    /// Set when `dial` is a socket bound on this relay or a program of the host.
    pub lease: Option<Lease>,
}

// Public, so the policy would let a dial to one through, yet it reaches this host: only a port on record is routed
// there, onto the socket that holds it, and a TCP connection on one of the host's public ports, which the host sends on
// to a tunnel.
struct Own {
    addresses: Vec<IpAddr>,
    // each kernel address's on-link prefix, widened to its /64 when longer: the relay may hold or gain any address in it
    links: Vec<(Ipv6Addr, u8)>,
}

// The bound address only picks where a dial onto an own address goes; a peer outside reaches the socket directly.
// Owner ids rise and are never reused, so an id also tells a lease from a later binding of the same port. No two
// bindings of one port have addresses that overlap. A carrier's port leads no dial anywhere, so it is kept apart, with
// the count of the carriers that serve on it.
#[derive(Default)]
struct Ports {
    held: HashMap<(Proto, u16), Vec<(IpAddr, u64)>>,
    carriers: HashMap<(Proto, u16), usize>,
    next_owner: u64,
}

impl Hairpin {
    /// A relay whose own addresses are `own_addresses`, plus those [`Hairpin::watch_kernel_ipv6`] reads, on a host that
    /// sends the ports of `public_ports` to IP tunnels: the forwarder's public ports and the other relays'.
    pub fn new(own_addresses: Vec<IpAddr>, public_ports: Vec<RangeInclusive<u16>>) -> Self {
        let own = Arc::new(RwLock::new(Own::new(&own_addresses, &[])));
        Self { own, given: own_addresses, ports: Arc::default(), public: public_ports, _host_udp: Vec::new() }
    }

    /// The same on a host whose own programs listen on `ports` over UDP, for sessions to reach. Each port is on record
    /// as one a socket bound on every address holds, so a datagram to an own address there goes to loopback, and no
    /// session binds it.
    pub fn with_host_udp(self, ports: &[u16]) -> Self {
        let hold = |&port| self.register(Proto::Udp, SocketAddr::from((Ipv6Addr::UNSPECIFIED, port))).ok();
        Self { _host_udp: ports.iter().filter_map(hold).collect(), ..self }
    }

    /// Whether the host sends what reaches its own addresses on `port` to an IP tunnel, of this relay or another.
    pub fn is_public(&self, port: u16) -> bool {
        self.public.iter().any(|ports| ports.contains(&port))
    }

    /// Adds the node's public IPv6 addresses, as the kernel lists them, to the own addresses: now, then again every
    /// second on a thread of its own, so an address a router advertisement adds later is the relay's own within a
    /// second. Call it once, before the relay takes sessions. The thread ends within a second of `self` being dropped.
    ///
    /// The list is `/proc/net/if_inet6` on Linux, what `getifaddrs` gives on macOS, iOS and Android, and what
    /// `GetAdaptersAddresses` gives on Windows. An error means the system's list exists but could not be read or
    /// parsed; it names no address. A Linux kernel with IPv6 off has no list, which reads as no IPv6. A failed later read keeps the
    /// addresses read before. On another system it reads nothing, starts no thread and adds no address.
    pub fn watch_kernel_ipv6(&self) -> std::io::Result<()> {
        if cfg!(target_os = "linux") {
            self.watch(KERNEL_IPV6.into())?;
        }
        #[cfg(any(target_vendor = "apple", target_os = "android"))]
        self.watch_with(ifaddrs::read)?;
        #[cfg(windows)]
        self.watch_with(adapters::read)?;
        Ok(())
    }

    /// The relay's own addresses now: the ones it was made with, then the public IPv6 addresses last read.
    pub fn own_addresses(&self) -> Vec<IpAddr> {
        self.own.read().unwrap().addresses.clone()
    }

    fn watch(&self, path: PathBuf) -> std::io::Result<JoinHandle<()>> {
        self.watch_with(move || read_if_inet6(&path))
    }

    // `read` gives the kernel's global IPv6 addresses with their prefix lengths, as parse_if_inet6 does.
    fn watch_with(
        &self,
        read: impl Fn() -> std::io::Result<Vec<(Ipv6Addr, u8)>> + Send + 'static,
    ) -> std::io::Result<JoinHandle<()>> {
        let kernel = read()?;
        *self.own.write().unwrap() = Own::new(&self.given, &kernel);
        let (own, given) = (Arc::downgrade(&self.own), self.given.clone());
        thread::Builder::new().name("own-ipv6".into()).spawn(move || loop {
            thread::sleep(REREAD);
            let Some(own) = own.upgrade() else { return };
            if let Ok(kernel) = read() {
                *own.write().unwrap() = Own::new(&given, &kernel);
            }
        })
    }

    /// Whether [`own_route`](Self::own_route) decides about `ip`, in any spelling, rather than the policy: one of the
    /// relay's own addresses, or an address on one of its own IPv6 links. It takes no lock that sessions' binds take.
    pub fn is_own(&self, ip: IpAddr) -> bool {
        let own = self.own.read().unwrap();
        is_own(ip, &own.addresses)
            || matches!(ip, IpAddr::V6(ip) if own.links.iter().any(|&(net, length)| on_link(ip, net, length)))
    }

    /// `None` when `target` is not one of the relay's own addresses, which leaves it to the policy. Otherwise the
    /// route to the socket bound on that port, or to the host's program there (see
    /// [`with_host_udp`](Self::with_host_udp)); for a TCP connection to an own IPv4 address, in any spelling, on one
    /// of the host's public ports, the route to that address itself with no lease, which the host sends on to the IP
    /// tunnel that holds the port; or a refusal, for UDP on a public port too. An address on one of the relay's own
    /// IPv6 links that is not its own is refused too: another host there, the router included, or an address the
    /// relay may take next.
    pub fn own_route(&self, proto: Proto, target: SocketAddr) -> Option<Result<Route, Refusal>> {
        let own = self.own.read().unwrap();
        if is_own(target.ip(), &own.addresses) {
            let route = self.hairpin_target(proto, target).or_else(|| self.public_target(proto, target));
            return Some(
                route.ok_or_else(|| Refusal::new(ErrorCode::REFUSED, "no session on the relay holds that port")),
            );
        }
        let IpAddr::V6(target) = target.ip() else { return None };
        own.links
            .iter()
            .any(|&(net, length)| on_link(target, net, length))
            .then(|| Err(Refusal::new(ErrorCode::REFUSED, "the relay does not reach its own network")))
    }

    fn hairpin_target(&self, proto: Proto, original: SocketAddr) -> Option<Route> {
        let ports = self.ports.lock().unwrap();
        let (ip, owner) = hairpin_route(ports.held.get(&(proto, original.port()))?, original)?;
        let lease = Lease { proto, port: original.port(), owner };
        Some(Route { dial: SocketAddr::new(ip, original.port()), lease: Some(lease) })
    }

    fn public_target(&self, proto: Proto, original: SocketAddr) -> Option<Route> {
        // the IPv4 spelling, since another one (6to4 for one) would be routed elsewhere
        let IpAddr::V4(ip) = unembed(original.ip()) else { return None };
        let dial = SocketAddr::from((ip, original.port()));
        (proto == Proto::Tcp && self.is_public(original.port())).then_some(Route { dial, lease: None })
    }

    /// Puts the address a session's socket is bound to on record, so a dial onto an own address at that port reaches
    /// the socket. Refused with `ADDRESS_IN_USE`, and nothing put on record, on a port one of the relay's carriers
    /// serves on in `proto` ([`hold_for_carrier`](Self::hold_for_carrier)), at any address, and when another socket on
    /// record holds the port at an address that overlaps this one, as Linux refuses such a bind: `::` overlaps every
    /// address of both families, `0.0.0.0` every IPv4 address and `::`, and two other addresses overlap when they are
    /// one address, an IPv4-mapped one read as its IPv4 address. The check and the record are one step, so of two binds
    /// that overlap one is refused.
    pub fn register(&self, proto: Proto, bound: SocketAddr) -> Result<BoundPort, Refusal> {
        let key = (proto, bound.port());
        let mut ports = self.ports.lock().unwrap();
        if let Some(refusal) = ports.refusal(proto, bound) {
            return Err(refusal);
        }
        let owner = ports.next_owner;
        ports.next_owner += 1;
        ports.held.entry(key).or_default().push((bound.ip(), owner));
        Ok(BoundPort { ports: self.ports.clone(), lease: Lease { proto, port: bound.port(), owner } })
    }

    /// Refuses `port` in `proto` to every socket of a session, at every address, until the guard is dropped: the port
    /// a carrier of the relay serves on. A dial onto an own address at that port leads to no socket of the relay.
    pub fn hold_for_carrier(&self, proto: Proto, port: u16) -> CarrierPort {
        *self.ports.lock().unwrap().carriers.entry((proto, port)).or_default() += 1;
        CarrierPort { ports: self.ports.clone(), key: (proto, port) }
    }

    /// Binds a session's socket with `bind`, then puts it on record ([`register`](Self::register)): the socket, the
    /// address it took and its record. A port the client named and the record refuses is answered before `bind` is
    /// called. A failed bind, and a socket the record refuses once it is bound, as when another bind of the port came
    /// between, are answered with their refusal, but for a bind of port 0, whose port the system chose: that one is
    /// bound again, three times in all, and the sockets refused so far are held until this returns, so that the
    /// system gives another port.
    pub async fn bind_on_record<T, F>(
        &self,
        proto: Proto,
        local: SocketAddr,
        mut bind: impl FnMut() -> F,
    ) -> Result<(T, SocketAddr, BoundPort), Refusal>
    where
        F: Future<Output = std::io::Result<(T, SocketAddr)>>,
    {
        // A port the client named is asked of the record first, so that no socket is made for a bind the record
        // refuses: where the system lets such a bind through, as macOS does for a listener beside one at every
        // address, the socket would take what was meant for the one that holds the port for as long as it lived.
        if local.port() != 0 {
            if let Some(refusal) = self.ports.lock().unwrap().refusal(proto, local) {
                return Err(refusal);
            }
        }
        let mut refused = Vec::new();
        loop {
            let (socket, bound) = bind().await.map_err(|failure| Refusal::from_io(&failure))?;
            match self.register(proto, bound) {
                Ok(on_record) => return Ok((socket, bound, on_record)),
                Err(_) if local.port() == 0 && refused.len() + 1 < PORT_0_ATTEMPTS => refused.push(socket),
                Err(refusal) => return Err(refusal),
            }
        }
    }

    /// Whether the socket `lease` leads to is still on record.
    pub fn is_live(&self, lease: &Lease) -> bool {
        let ports = self.ports.lock().unwrap();
        let owners = ports.held.get(&(lease.proto, lease.port));
        owners.is_some_and(|owners| owners.iter().any(|&(_, owner)| owner == lease.owner))
    }

    /// Whether the socket `lease` leads to is bound on every address.
    pub fn binds_every(&self, lease: &Lease) -> bool {
        let ports = self.ports.lock().unwrap();
        let owners = ports.held.get(&(lease.proto, lease.port));
        owners.is_some_and(|owners| owners.iter().any(|&(ip, owner)| owner == lease.owner && ip.is_unspecified()))
    }

    /// `address` as a peer outside the relay knows it: a loopback address of a relay socket becomes the relay's
    /// public address of that family.
    pub fn public_spelling(&self, address: SocketAddr) -> SocketAddr {
        let own = self.own.read().unwrap();
        let v4 = own.addresses.iter().find(|ip| ip.is_ipv4()).copied();
        let v6 = own.addresses.iter().find(|ip| ip.is_ipv6()).copied();
        let v4_mapped = match v4 {
            Some(IpAddr::V4(v4)) => Some(IpAddr::V6(v4.to_ipv6_mapped())),
            _ => None,
        };
        let public = match address.ip() {
            IpAddr::V4(ip) if ip.is_loopback() => v4,
            IpAddr::V6(ip) if ip.is_loopback() => v6.or(v4_mapped),
            IpAddr::V6(ip) if embedded_v4(ip).is_some_and(|ip| ip.is_loopback()) => v4_mapped,
            _ => None,
        };
        public.map_or(address, |ip| SocketAddr::new(ip, address.port()))
    }
}

impl Ports {
    /// Why no socket of a session may hold `at` in `proto`, when none may.
    fn refusal(&self, proto: Proto, at: SocketAddr) -> Option<Refusal> {
        let key = (proto, at.port());
        if self.carriers.contains_key(&key) {
            return Some(Refusal::new(ErrorCode::ADDRESS_IN_USE, "the relay serves its clients on the port"));
        }
        let held = self.held.get(&key)?;
        held.iter()
            .any(|&(ip, _)| overlap(ip, at.ip()))
            .then(|| Refusal::new(ErrorCode::ADDRESS_IN_USE, "another socket on the relay holds the port"))
    }
}

impl Drop for BoundPort {
    fn drop(&mut self) {
        let key = (self.lease.proto, self.lease.port);
        let mut ports = self.ports.lock().unwrap();
        if let Some(owners) = ports.held.get_mut(&key) {
            owners.retain(|&(_, owner)| owner != self.lease.owner);
            if owners.is_empty() {
                ports.held.remove(&key);
            }
        }
    }
}

impl Drop for CarrierPort {
    fn drop(&mut self) {
        let mut ports = self.ports.lock().unwrap();
        if let Some(carriers) = ports.carriers.get_mut(&self.key) {
            *carriers -= 1;
            if *carriers == 0 {
                ports.carriers.remove(&self.key);
            }
        }
    }
}

impl Own {
    fn new(given: &[IpAddr], kernel: &[(Ipv6Addr, u8)]) -> Self {
        let mut own = Self { addresses: given.to_vec(), links: Vec::new() };
        for &(address, length) in kernel {
            if !is_public(IpAddr::V6(address)) {
                continue;
            }
            if !own.addresses.contains(&IpAddr::V6(address)) {
                own.addresses.push(IpAddr::V6(address));
            }
            own.links.push((address, length.min(64)));
        }
        own
    }
}

fn read_if_inet6(path: &Path) -> std::io::Result<Vec<(Ipv6Addr, u8)>> {
    match std::fs::read_to_string(path) {
        Ok(text) => parse_if_inet6(&text),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(Vec::new()),
        Err(e) => Err(e),
    }
}

// One line per address: 32 hex digits, then the interface index, prefix length, scope, flags and name, the numbers
// in hex. Scope 00 is global, which Linux also gives a unique local address (Own::new leaves it out, as it is not
// public), and an address still in duplicate address detection is listed too, so it is the relay's own before it can
// receive. The error names no address, since callers log it.
fn parse_if_inet6(text: &str) -> std::io::Result<Vec<(Ipv6Addr, u8)>> {
    let malformed = || Error::new(ErrorKind::InvalidData, "malformed line in /proc/net/if_inet6");
    let mut global = Vec::new();
    for line in text.lines().filter(|l| !l.trim().is_empty()) {
        let fields: Vec<&str> = line.split_whitespace().collect();
        let [address, _, length, scope, _, _] = fields[..] else {
            return Err(malformed());
        };
        let address = Some(address)
            .filter(|a| a.len() == 32)
            .and_then(|a| u128::from_str_radix(a, 16).ok())
            .ok_or_else(malformed)?;
        let length = u8::from_str_radix(length, 16).ok().filter(|l| *l <= 128).ok_or_else(malformed)?;
        if u8::from_str_radix(scope, 16).map_err(|_| malformed())? == 0 {
            global.push((Ipv6Addr::from_bits(address), length));
        }
    }
    Ok(global)
}

// Linux gives scope 00 to every address but loopback, link local (fe80::/10) and site local (fec0::/10) ones, whatever
// its flags: a unique local address, a temporary one and one still in duplicate address detection are in. getifaddrs
// and GetAdaptersAddresses list those too, flags aside.
#[cfg(any(target_vendor = "apple", target_os = "android", windows))]
fn in_global_scope(address: Ipv6Addr) -> bool {
    !address.is_loopback() && !matches!(address.segments()[0] & 0xffc0, 0xfe80 | 0xfec0)
}

/// The kernel's IPv6 addresses as `getifaddrs` lists them, on Apple's systems and on Android, which gives no app
/// `/proc/net` since Android 10.
#[cfg(any(target_vendor = "apple", target_os = "android"))]
mod ifaddrs {
    use std::io::Error;
    use std::net::Ipv6Addr;

    /// The addresses of `list` that parse_if_inet6 would keep on Linux.
    pub(super) fn read() -> std::io::Result<Vec<(Ipv6Addr, u8)>> {
        let mut list = list()?;
        list.retain(|&(address, _)| super::in_global_scope(address));
        Ok(list)
    }

    /// Every IPv6 address of every interface, with the prefix length of its netmask.
    pub(super) fn list() -> std::io::Result<Vec<(Ipv6Addr, u8)>> {
        let mut head = std::ptr::null_mut();
        // SAFETY: `head` is a valid place for the pointer to the list.
        if unsafe { libc::getifaddrs(&mut head) } != 0 {
            return Err(Error::last_os_error());
        }
        let mut addresses = Vec::new();
        let mut next = head;
        // nothing in the walk returns early, so the list is freed below on every path
        while !next.is_null() {
            // SAFETY: `next` is the list's head or an entry's ifa_next, so an entry of the list, valid until
            // freeifaddrs. The entry is copied, so no reference into the list is made.
            let entry = unsafe { next.read() };
            next = entry.ifa_next;
            if entry.ifa_addr.is_null() || entry.ifa_netmask.is_null() {
                continue;
            }
            // SAFETY: a non-null ifa_addr points at a sockaddr of the list, which holds at least its length and family.
            let family = unsafe { (&raw const (*entry.ifa_addr).sa_family).read() };
            if libc::c_int::from(family) != libc::AF_INET6 {
                continue;
            }
            // SAFETY: both point at sockaddrs of the list. An AF_INET6 address has an IPv6 netmask.
            let (address, netmask) = unsafe { (sockaddr_in6(entry.ifa_addr), sockaddr_in6(entry.ifa_netmask)) };
            addresses.push((Ipv6Addr::from(address.sin6_addr.s6_addr), prefix_length(netmask.sin6_addr.s6_addr)));
        }
        // SAFETY: `head` came from getifaddrs, is freed once, and nothing reads the list after this.
        unsafe { libc::freeifaddrs(head) };
        Ok(addresses)
    }

    /// The sockaddr at `address`, which Android gives whole.
    ///
    /// # Safety
    ///
    /// `address` points at a readable sockaddr_in6.
    #[cfg(target_os = "android")]
    unsafe fn sockaddr_in6(address: *const libc::sockaddr) -> libc::sockaddr_in6 {
        // SAFETY: the caller's promise. The list aligns its entries for any sockaddr, and a copy needs none.
        unsafe { address.cast::<libc::sockaddr_in6>().read_unaligned() }
    }

    /// The sockaddr at `address` as a sockaddr_in6, its bytes past its length zero: a netmask may stop after its last
    /// nonzero byte.
    ///
    /// # Safety
    ///
    /// `address` points at a readable sockaddr: its first byte, its length, and as many bytes as that length.
    #[cfg(target_vendor = "apple")]
    pub(super) unsafe fn sockaddr_in6(address: *const libc::sockaddr) -> libc::sockaddr_in6 {
        // SAFETY: an all-zero sockaddr_in6 is valid.
        let mut whole: libc::sockaddr_in6 = unsafe { std::mem::zeroed() };
        // SAFETY: the caller's promise, and no more bytes than `whole` holds are written to it.
        unsafe {
            let length = usize::from((&raw const (*address).sa_len).read()).min(size_of::<libc::sockaddr_in6>());
            std::ptr::copy_nonoverlapping(address.cast::<u8>(), (&raw mut whole).cast::<u8>(), length);
        }
        whole
    }

    /// The prefix length a netmask spells: its leading one bits.
    pub(super) fn prefix_length(netmask: [u8; 16]) -> u8 {
        u128::from_be_bytes(netmask).leading_ones() as u8
    }
}

/// The system's IPv6 addresses as `GetAdaptersAddresses` lists them, on Windows.
#[cfg(windows)]
mod adapters {
    use std::io::Error;
    use std::net::Ipv6Addr;

    use windows_sys::Win32::Foundation::{ERROR_BUFFER_OVERFLOW, ERROR_NO_DATA, ERROR_SUCCESS};
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        GetAdaptersAddresses, GAA_FLAG_SKIP_ANYCAST, GAA_FLAG_SKIP_DNS_SERVER, GAA_FLAG_SKIP_FRIENDLY_NAME,
        GAA_FLAG_SKIP_MULTICAST, IP_ADAPTER_ADDRESSES_LH,
    };
    use windows_sys::Win32::Networking::WinSock::{AF_INET6, SOCKADDR_IN6};

    /// The addresses of `list` that parse_if_inet6 would keep on Linux.
    pub(super) fn read() -> std::io::Result<Vec<(Ipv6Addr, u8)>> {
        let mut list = list()?;
        list.retain(|&(address, _)| super::in_global_scope(address));
        Ok(list)
    }

    /// Every IPv6 address of every adapter, with the length of its prefix on the link.
    pub(super) fn list() -> std::io::Result<Vec<(Ipv6Addr, u8)>> {
        const UNICAST_ONLY: u32 =
            GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_DNS_SERVER | GAA_FLAG_SKIP_FRIENDLY_NAME;
        // The system says how much room its list takes only once it was given too little, and the list may have grown
        // by the next call. 15 KB is where Microsoft says to start.
        let mut size = 15 * 1024_u32;
        for _ in 0..4 {
            // of u64, so that the room is aligned as the list's entries are
            let mut room = vec![0_u64; (size as usize).div_ceil(size_of::<u64>())];
            let first = room.as_mut_ptr().cast::<IP_ADAPTER_ADDRESSES_LH>();
            let family = u32::from(AF_INET6);
            // SAFETY: `first` points at `size` writable bytes or more, aligned for an entry, and `size` is a valid
            // place for the size the list takes.
            match unsafe { GetAdaptersAddresses(family, UNICAST_ONLY, std::ptr::null(), first, &mut size) } {
                // SAFETY: the call succeeded, so `first` heads the list it wrote into `room`, which lives until the
                // walk is done.
                ERROR_SUCCESS => return Ok(unsafe { walk(first) }),
                // no adapter holds an IPv6 address
                ERROR_NO_DATA => return Ok(Vec::new()),
                ERROR_BUFFER_OVERFLOW => {}
                code => return Err(Error::from_raw_os_error(code as i32)),
            }
        }
        Err(Error::other("the list of adapters outgrew its room four times"))
    }

    /// The IPv6 addresses of the list `first` heads.
    ///
    /// # Safety
    ///
    /// `first` is null or heads a list a successful `GetAdaptersAddresses` wrote, whose room is still alive.
    unsafe fn walk(first: *const IP_ADAPTER_ADDRESSES_LH) -> Vec<(Ipv6Addr, u8)> {
        let mut addresses = Vec::new();
        let mut adapter = first;
        while !adapter.is_null() {
            // SAFETY: `adapter` is the list's head or an entry's Next, so an entry of the list. It is copied, so no
            // reference into the list is made.
            let entry = unsafe { adapter.read() };
            adapter = entry.Next;
            let mut unicast = entry.FirstUnicastAddress;
            while !unicast.is_null() {
                // SAFETY: as above, for the adapter's own list of addresses.
                let held = unsafe { unicast.read() };
                unicast = held.Next;
                let (address, length) = (held.Address.lpSockaddr, held.Address.iSockaddrLength as usize);
                if address.is_null() || length < size_of::<SOCKADDR_IN6>() {
                    continue;
                }
                // SAFETY: `address` points at `length` bytes of the list, a whole sockaddr_in6 or more, at any
                // alignment.
                let address = unsafe { address.cast::<SOCKADDR_IN6>().read_unaligned() };
                if address.sin6_family != AF_INET6 {
                    continue;
                }
                // SAFETY: every bit pattern of the address is valid as its 16 bytes.
                addresses.push((Ipv6Addr::from(unsafe { address.sin6_addr.u.Byte }), held.OnLinkPrefixLength));
            }
        }
        addresses
    }
}

/// Whether `ip` and `net` share their first `length` bits, 0 to 128.
fn on_link(ip: Ipv6Addr, net: Ipv6Addr, length: u8) -> bool {
    (ip.to_bits() ^ net.to_bits()).checked_shr(128 - u32::from(length)).unwrap_or(0) == 0
}

fn is_own(ip: IpAddr, own: &[IpAddr]) -> bool {
    own.iter().any(|&own| unembed(own) == unembed(ip))
}

fn unembed(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => embedded_v4(v6).map_or(ip, IpAddr::V4),
        v4 => v4,
    }
}

// Whether two binds of one port clash, as Linux judges them. An IPv4-mapped address is read as its IPv4 address, which
// a socket bound to it holds (Linux 7.2 and macOS 27.2, measured 2026-12-11); the other spellings `unembed` reads are
// IPv6 addresses of their own here.
fn overlap(a: IpAddr, b: IpAddr) -> bool {
    let holds_every = |ip: IpAddr, other: IpAddr| match ip {
        IpAddr::V6(ip) => ip.is_unspecified(),
        IpAddr::V4(ip) => ip.is_unspecified() && other.is_ipv4(),
    };
    let (a, b) = (a.to_canonical(), b.to_canonical());
    a == b || holds_every(a, b) || holds_every(b, a)
}

// Exact-family bindings outrank cross-family ones, and a tier holding routes to different addresses is refused rather
// than picked at random. The record holds no two bindings of a port whose addresses overlap, so no two of a tier lead
// to one address.
fn hairpin_route(owners: &[(IpAddr, u64)], original: SocketAddr) -> Option<(IpAddr, u64)> {
    let exact_exists = owners.iter().any(|(ip, _)| ip.is_ipv4() == original.is_ipv4());
    let mut route: Option<(IpAddr, u64)> = None;
    for &(bound_ip, owner) in owners {
        if exact_exists && bound_ip.is_ipv4() != original.is_ipv4() {
            continue;
        }
        let dial = hairpin_dial_ip(bound_ip, original);
        match route {
            Some((previous, _)) if previous != dial => return None,
            _ => route = Some((dial, owner)),
        }
    }
    route
}

fn hairpin_dial_ip(bound_ip: IpAddr, original: SocketAddr) -> IpAddr {
    match (bound_ip, original.is_ipv4()) {
        (IpAddr::V4(v4), true) => IpAddr::V4(if v4.is_unspecified() { Ipv4Addr::LOCALHOST } else { v4 }),
        // A concrete IPv6 bind is dialed at its own address even from an IPv4 spelling: TCP opens a fresh socket in
        // the dial's family, and a UDP sender that cannot carry IPv6 fails per packet with the system's error.
        (IpAddr::V6(v6), true) => {
            if v6.is_unspecified() {
                IpAddr::V4(Ipv4Addr::LOCALHOST)
            } else {
                IpAddr::V6(v6)
            }
        }
        (IpAddr::V4(v4), false) => {
            IpAddr::V6(if v4.is_unspecified() { Ipv4Addr::LOCALHOST } else { v4 }.to_ipv6_mapped())
        }
        (IpAddr::V6(v6), false) => {
            if !v6.is_unspecified() {
                IpAddr::V6(v6)
            } else if matches!(original.ip(), IpAddr::V6(o) if embedded_v4(o).is_some()) {
                // The receiver sees the loopback address dialed as the source, and public_spelling turns ::1 into the
                // relay's own IPv6, so an IPv4 spelling must come back as IPv4 or the reply reads as another address.
                IpAddr::V6(Ipv4Addr::LOCALHOST.to_ipv6_mapped())
            } else {
                IpAddr::V6(Ipv6Addr::LOCALHOST)
            }
        }
    }
}

/// Where `session` may send for `target`: the relay's own addresses are decided here, every other by the policy.
pub(crate) fn route<S: Session>(
    hairpin: &Hairpin,
    session: &S,
    proto: Proto,
    target: SocketAddr,
) -> Result<Route, Refusal> {
    match hairpin.own_route(proto, target) {
        Some(own) => own,
        None => session.check_egress(proto, target).map(|()| Route { dial: target, lease: None }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const REFUSED: Option<Result<SocketAddr, ErrorCode>> = Some(Err(ErrorCode::REFUSED));

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    fn sa(s: &str) -> SocketAddr {
        s.parse().unwrap()
    }

    impl Hairpin {
        /// Takes `kernel` as the kernel's list of IPv6 addresses, which [`Hairpin::watch_kernel_ipv6`] reads.
        pub(crate) fn take_kernel_list(&self, kernel: &str) {
            *self.own.write().unwrap() = Own::new(&self.given, &parse_if_inet6(kernel).unwrap());
        }

        /// Whether a carrier holds `port` in `proto` ([`Hairpin::hold_for_carrier`]).
        pub(crate) fn carrier_holds(&self, proto: Proto, port: u16) -> bool {
            self.ports.lock().unwrap().carriers.contains_key(&(proto, port))
        }
    }

    fn relay(given: &[&str], kernel: &str) -> Hairpin {
        let hairpin = Hairpin::new(given.iter().map(|s| ip(s)).collect(), Vec::new());
        hairpin.take_kernel_list(kernel);
        hairpin
    }

    fn dial(hairpin: &Hairpin, proto: Proto, target: &str) -> Option<Result<SocketAddr, ErrorCode>> {
        hairpin.own_route(proto, sa(target)).map(|route| route.map(|r| r.dial).map_err(|r| r.code))
    }

    /// The code `bound` is refused with, or `None` when it went on record, where it stays no longer than this call.
    fn refusal(hairpin: &Hairpin, proto: Proto, bound: &str) -> Option<ErrorCode> {
        hairpin.register(proto, sa(bound)).err().map(|refusal| refusal.code)
    }

    fn soon(done: impl Fn() -> bool) -> bool {
        (0..30).any(|_| {
            thread::sleep(Duration::from_millis(100));
            done()
        })
    }

    // Kernel addresses must be public to count, so they come from unassigned global space (3000::/16) rather than
    // the documentation prefix, which is not public. An operator's own addresses are taken as given.
    // A global /64, a /128 held alone, an on-link /48, link local, loopback, a unique local, and a global still in
    // duplicate address detection.
    const IF_INET6: &str = "\
30000001000200000000000000000005 06 40 00 80    eth0
300000010003000000000000000000aa 06 80 00 80    eth0
30000004000000000000000000000001 06 30 00 80    eth0
fe800000000000000000000000000001 06 40 20 80    eth0
00000000000000000000000000000001 01 80 10 80       lo
fd000000000000000000000000000001 06 40 00 80    eth0
30000005000000000000000000000007 06 40 00 40    eth0
";

    #[test]
    fn own_addresses_match_in_every_spelling() {
        let own = [ip("203.0.113.7"), ip("2001:db8::1")];
        for s in ["203.0.113.7", "::ffff:203.0.113.7", "::ffff:0:cb00:7107", "2002:cb00:7107::1", "2001:db8::1"] {
            assert!(is_own(ip(s), &own), "{s} should be an own address");
        }
        for s in ["198.51.100.1", "2001:db8::2"] {
            assert!(!is_own(ip(s), &own), "{s} should not be an own address");
        }
        assert!(!is_own(ip("203.0.113.7"), &[]));
        for s in ["203.0.113.7", "::ffff:203.0.113.7", "2002:cb00:7107::1"] {
            assert!(is_own(ip(s), &[ip("::ffff:203.0.113.7")]), "{s} should match an own address given mapped");
        }
    }

    #[test]
    fn only_a_port_a_session_holds_is_routed() {
        let hairpin = relay(&["203.0.113.7"], "");
        let tcp = hairpin.register(Proto::Tcp, sa("0.0.0.0:41001")).unwrap();
        let udp = hairpin.register(Proto::Udp, sa("0.0.0.0:41002")).unwrap();

        assert_eq!(dial(&hairpin, Proto::Tcp, "203.0.113.7:41001"), Some(Ok(sa("127.0.0.1:41001"))));
        assert_eq!(dial(&hairpin, Proto::Udp, "203.0.113.7:41002"), Some(Ok(sa("127.0.0.1:41002"))));
        assert_eq!(dial(&hairpin, Proto::Tcp, "[::ffff:203.0.113.7]:41001"), Some(Ok(sa("[::ffff:127.0.0.1]:41001"))));
        assert_eq!(dial(&hairpin, Proto::Udp, "203.0.113.7:41001"), REFUSED);
        assert_eq!(dial(&hairpin, Proto::Tcp, "203.0.113.7:41002"), REFUSED);
        assert_eq!(dial(&hairpin, Proto::Tcp, "203.0.113.7:22"), REFUSED);
        assert_eq!(dial(&hairpin, Proto::Tcp, "198.51.100.1:443"), None);
        assert_eq!(dial(&hairpin, Proto::Tcp, "10.0.0.1:80"), None);

        drop(tcp);
        assert_eq!(dial(&hairpin, Proto::Tcp, "203.0.113.7:41001"), REFUSED);
        drop(udp);
    }

    #[test]
    fn a_tcp_connection_to_an_own_ipv4_address_on_a_public_port_goes_to_that_address_through_the_host() {
        let hairpin = Hairpin::new(vec![ip("203.0.113.7"), ip("2001:db8::1")], vec![30000..=30007, 31000..=31039]);
        for target in ["203.0.113.7:30000", "[::ffff:203.0.113.7]:30007", "[2002:cb00:7107::1]:31039"] {
            let route = hairpin.own_route(Proto::Tcp, sa(target)).unwrap().unwrap();
            let port = sa(target).port();
            assert_eq!((route.dial, route.lease), (SocketAddr::from(([203, 0, 113, 7], port)), None), "{target}");
        }
        for (proto, target) in [
            (Proto::Udp, "203.0.113.7:30000"),
            (Proto::Udp, "[::ffff:203.0.113.7]:31000"),
            (Proto::Other(47), "203.0.113.7:30000"),
            (Proto::Tcp, "[2001:db8::1]:30000"),
            (Proto::Tcp, "203.0.113.7:29999"),
            (Proto::Tcp, "203.0.113.7:30008"),
            (Proto::Tcp, "203.0.113.7:31040"),
        ] {
            assert_eq!(dial(&hairpin, proto, target), REFUSED, "{proto:?} {target}");
        }
        assert_eq!(dial(&hairpin, Proto::Tcp, "198.51.100.1:30000"), None, "not an own address");
        // a port a session holds still leads to its socket
        let _held = hairpin.register(Proto::Tcp, sa("0.0.0.0:41001")).unwrap();
        assert_eq!(dial(&hairpin, Proto::Tcp, "203.0.113.7:41001"), Some(Ok(sa("127.0.0.1:41001"))));
        assert_eq!(dial(&relay(&["203.0.113.7"], ""), Proto::Tcp, "203.0.113.7:30000"), REFUSED, "no public ports");
    }

    #[test]
    fn a_datagram_to_an_own_address_on_a_named_udp_port_of_the_host_goes_to_loopback_and_nothing_else_does() {
        let hairpin = relay(&["203.0.113.7", "2001:db8::1"], IF_INET6).with_host_udp(&[51820]);
        for (target, dialed) in [
            ("203.0.113.7:51820", "127.0.0.1:51820"),
            ("[::ffff:203.0.113.7]:51820", "[::ffff:127.0.0.1]:51820"),
            ("[2001:db8::1]:51820", "[::1]:51820"),
            ("[3000:1:2::5]:51820", "[::1]:51820"),
        ] {
            assert_eq!(dial(&hairpin, Proto::Udp, target), Some(Ok(sa(dialed))), "{target}");
        }
        for (proto, target) in [
            (Proto::Tcp, "203.0.113.7:51820"),
            (Proto::Other(17), "203.0.113.7:51820"),
            (Proto::Udp, "203.0.113.7:51821"),
            (Proto::Udp, "203.0.113.7:22"),
            (Proto::Udp, "[3000:1:2::6]:51820"), // another host on the relay's own link
        ] {
            assert_eq!(dial(&hairpin, proto, target), REFUSED, "{proto:?} {target}");
        }
        assert_eq!(dial(&hairpin, Proto::Udp, "198.51.100.1:51820"), None, "not an own address");
        // the port stays the program's, also while the program is away
        for bound in ["0.0.0.0:51820", "[::]:51820", "203.0.113.7:51820", "127.0.0.1:51820"] {
            let refused = hairpin.register(Proto::Udp, sa(bound)).err().map(|refusal| refusal.code);
            assert_eq!(refused, Some(ErrorCode::ADDRESS_IN_USE), "{bound}");
        }
        assert!(hairpin.register(Proto::Tcp, sa("0.0.0.0:51820")).is_ok());
        assert_eq!(dial(&relay(&["203.0.113.7"], ""), Proto::Udp, "203.0.113.7:51820"), REFUSED, "no port named");
    }

    #[test]
    fn the_route_follows_the_bound_address() {
        let hairpin = relay(&["203.0.113.7"], "");
        let _any_v6 = hairpin.register(Proto::Tcp, sa("[::]:41003")).unwrap();
        let _pinned = hairpin.register(Proto::Tcp, sa("127.0.0.1:41004")).unwrap();

        assert_eq!(dial(&hairpin, Proto::Tcp, "203.0.113.7:41003"), Some(Ok(sa("127.0.0.1:41003"))));
        assert_eq!(dial(&hairpin, Proto::Tcp, "[::ffff:203.0.113.7]:41003"), Some(Ok(sa("[::ffff:127.0.0.1]:41003"))));
        assert_eq!(dial(&hairpin, Proto::Tcp, "203.0.113.7:41004"), Some(Ok(sa("127.0.0.1:41004"))));
        assert_eq!(dial(&hairpin, Proto::Tcp, "[::ffff:203.0.113.7]:41004"), Some(Ok(sa("[::ffff:127.0.0.1]:41004"))));
    }

    #[test]
    fn bindings_to_different_addresses_on_one_port_are_refused_as_ambiguous() {
        let hairpin = relay(&["203.0.113.7"], "");
        let first = hairpin.register(Proto::Tcp, sa("127.0.0.1:41010")).unwrap();
        let second = hairpin.register(Proto::Tcp, sa("10.42.0.5:41010")).unwrap();
        assert_eq!(dial(&hairpin, Proto::Tcp, "203.0.113.7:41010"), REFUSED);
        drop(first);
        assert_eq!(dial(&hairpin, Proto::Tcp, "203.0.113.7:41010"), Some(Ok(sa("10.42.0.5:41010"))));
        drop(second);
        assert_eq!(dial(&hairpin, Proto::Tcp, "203.0.113.7:41010"), REFUSED);
    }

    #[test]
    fn dropping_the_newer_binding_restores_the_older_route() {
        let hairpin = relay(&["203.0.113.7"], "");
        let first = hairpin.register(Proto::Tcp, sa("127.0.0.1:41011")).unwrap();
        let second = hairpin.register(Proto::Tcp, sa("10.42.0.5:41011")).unwrap();
        drop(second);
        assert_eq!(dial(&hairpin, Proto::Tcp, "203.0.113.7:41011"), Some(Ok(sa("127.0.0.1:41011"))));
        drop(first);
        assert_eq!(dial(&hairpin, Proto::Tcp, "203.0.113.7:41011"), REFUSED);
    }

    #[test]
    fn a_binding_that_overlaps_one_on_record_is_refused_and_the_first_keeps_its_record_and_routes() {
        let hairpin = relay(&["203.0.113.7", "2001:db8::1"], "");
        let first = hairpin.register(Proto::Udp, sa("0.0.0.0:41018")).unwrap();
        let targets = ["203.0.113.7:41018", "[::ffff:203.0.113.7]:41018"];
        let routes = || targets.map(|target| hairpin.own_route(Proto::Udp, sa(target)));
        let before = routes();
        for second in ["0.0.0.0", "127.0.0.1", "10.42.0.5", "[::]", "[::ffff:127.0.0.1]"] {
            let second = format!("{second}:41018");
            assert_eq!(refusal(&hairpin, Proto::Udp, &second), Some(ErrorCode::ADDRESS_IN_USE), "{second}");
        }
        assert_eq!(routes(), before);
        let route = before[0].clone().unwrap().unwrap();
        assert_eq!((route.dial, route.lease), (sa("127.0.0.1:41018"), Some(first.lease)));
        assert!(hairpin.is_live(&first.lease) && hairpin.binds_every(&first.lease));
        assert_eq!(hairpin.ports.lock().unwrap().held[&(Proto::Udp, 41018)].len(), 1, "a refused bind left nothing");
        assert_eq!(dial(&hairpin, Proto::Udp, "[2001:db8::1]:41018"), Some(Ok(sa("[::ffff:127.0.0.1]:41018"))));
        drop(first);
        assert!(hairpin.ports.lock().unwrap().held.is_empty());
        let _second = hairpin.register(Proto::Udp, sa("127.0.0.1:41018")).expect("free once the first went");
    }

    // Each pair of addresses a socket may report, the row's bound first and the column's second, in both protocols:
    // 1 where the second is refused. Linux 7.2 refused and took the pairs of ::, 0.0.0.0, 127.0.0.1, ::1,
    // ::ffff:127.0.0.1 and ::ffff:0.0.0.0 so, in UDP and in TCP (measured 2026-12-11). The last three are 127.0.0.1 in
    // an IPv4-compatible, a 6to4 and a NAT64 spelling, which a socket takes for IPv6 addresses.
    #[test]
    fn a_binding_is_refused_beside_one_whose_address_overlaps_its_own_on_the_same_protocol_and_port() {
        let addresses = [
            "::", "0.0.0.0", "127.0.0.1", "10.42.0.5", "::1", "3000:1:2::1", "::ffff:127.0.0.1", "::ffff:0.0.0.0",
            "::127.0.0.1", "2002:7f00:1::1", "64:ff9b::7f00:1",
        ];
        let refused = [
            "11111111111",
            "11110011000",
            "11100011000",
            "11010001000",
            "10001000000",
            "10000100000",
            "11100011000",
            "11110011000",
            "10000000100",
            "10000000010",
            "10000000001",
        ];
        let at = |address: &str, port: u16| SocketAddr::new(ip(address), port);
        for (first, row) in addresses.into_iter().zip(refused) {
            for (second, refused) in addresses.into_iter().zip(row.chars()) {
                for (proto, other) in [(Proto::Tcp, Proto::Udp), (Proto::Udp, Proto::Tcp)] {
                    let hairpin = relay(&["203.0.113.7"], "");
                    let _first = hairpin.register(proto, at(first, 41060)).unwrap();
                    let _other_protocol = hairpin.register(other, at(second, 41060)).expect("the other protocol");
                    let _other_port = hairpin.register(proto, at(second, 41061)).expect("another port");
                    let second_bind = hairpin.register(proto, at(second, 41060)).map(drop).map_err(|r| r.code);
                    let expected = if refused == '1' { Err(ErrorCode::ADDRESS_IN_USE) } else { Ok(()) };
                    assert_eq!(second_bind, expected, "{proto:?}: {second} beside {first}");
                }
            }
        }
    }

    // The check and the record are one step: of binds that overlap, made at once, one passes.
    #[test]
    fn of_overlapping_bindings_made_at_once_one_passes() {
        let hairpin = relay(&["203.0.113.7"], "");
        for _ in 0..200 {
            let start = std::sync::Barrier::new(8);
            let passed = thread::scope(|scope| {
                let binds: Vec<_> = ["0.0.0.0", "[::]", "127.0.0.1", "[::ffff:127.0.0.1]"]
                    .iter()
                    .cycle()
                    .take(8)
                    .map(|address| {
                        let (hairpin, start) = (&hairpin, &start);
                        scope.spawn(move || {
                            start.wait();
                            hairpin.register(Proto::Udp, sa(&format!("{address}:41064")))
                        })
                    })
                    .collect();
                binds.into_iter().filter_map(|bind| bind.join().unwrap().ok()).collect::<Vec<_>>()
            });
            assert_eq!(passed.len(), 1);
        }
    }

    // The system chose the port of a bind of port 0, so a port the record refuses there is bound again, and a port the
    // client named is not.
    #[tokio::test]
    async fn a_bind_of_port_0_whose_port_is_refused_is_tried_again_three_times_in_all() {
        let hairpin = relay(&["203.0.113.7"], "");
        let hold = |port: u16| hairpin.register(Proto::Udp, SocketAddr::from(([0; 4], port))).unwrap();
        let _held = [41070, 41071, 41072].map(hold);
        // A system that gives `ports` in turn, whose sockets are tokens. Each bind notes how many sockets were alive.
        let system = |ports: Vec<u16>| {
            let (token, alive) = (Arc::new(()), Arc::new(Mutex::new(Vec::new())));
            let (noted, mut ports) = (alive.clone(), ports.into_iter());
            let bind = move || {
                noted.lock().unwrap().push(Arc::strong_count(&token) - 1);
                let port = ports.next().expect("no more binds than ports");
                std::future::ready(Ok((token.clone(), SocketAddr::from(([127, 0, 0, 1], port)))))
            };
            (bind, alive)
        };
        let any_port = sa("127.0.0.1:0");

        let (bind, alive) = system(vec![41070, 41071, 41080]);
        let (_, bound, _record) = hairpin.bind_on_record(Proto::Udp, any_port, bind).await.unwrap();
        assert_eq!(bound, sa("127.0.0.1:41080"));
        assert_eq!(*alive.lock().unwrap(), [0, 1, 2], "the sockets refused so far are held");

        let (bind, alive) = system(vec![41070, 41071, 41072, 41081]);
        let refused = hairpin.bind_on_record(Proto::Udp, any_port, bind).await.err().map(|r| r.code);
        assert_eq!((refused, alive.lock().unwrap().len()), (Some(ErrorCode::ADDRESS_IN_USE), 3));

        let (bind, alive) = system(vec![41070, 41082]);
        let refused = hairpin.bind_on_record(Proto::Udp, sa("127.0.0.1:41070"), bind).await.err().map(|r| r.code);
        let binds = alive.lock().unwrap().len();
        assert_eq!((refused, binds), (Some(ErrorCode::ADDRESS_IN_USE), 0), "a port named: no socket is made");
        let _carrier = hairpin.hold_for_carrier(Proto::Udp, 41074);
        let (bind, alive) = system(vec![41074]);
        let refused = hairpin.bind_on_record(Proto::Udp, sa("[::1]:41074"), bind).await.err().map(|r| r.code);
        let binds = alive.lock().unwrap().len();
        assert_eq!((refused, binds), (Some(ErrorCode::ADDRESS_IN_USE), 0), "a carrier's port named: no socket is made");

        // a named port that another bind took between the question and the bind: one socket, refused, not tried again
        let between = Mutex::new(None);
        let racing = || {
            *between.lock().unwrap() = Some(hairpin.register(Proto::Udp, sa("0.0.0.0:41073")).unwrap());
            std::future::ready(Ok(((), sa("127.0.0.1:41073"))))
        };
        let refused = hairpin.bind_on_record(Proto::Udp, sa("127.0.0.1:41073"), racing).await.err().map(|r| r.code);
        assert_eq!(refused, Some(ErrorCode::ADDRESS_IN_USE), "the record decides once the socket is bound");

        let failing = || std::future::ready(Err::<((), SocketAddr), _>(Error::from(ErrorKind::AddrInUse)));
        let failed = hairpin.bind_on_record(Proto::Udp, any_port, failing).await.err().map(|r| r.code);
        assert_eq!(failed, Some(ErrorCode::ADDRESS_IN_USE), "a bind the system refused, answered at once");
    }

    #[test]
    fn a_carrier_s_port_is_refused_at_every_address_in_its_protocol_alone_until_the_carrier_lets_it_go() {
        let hairpin = Hairpin::new(vec![ip("203.0.113.7"), ip("2001:db8::1")], vec![30000..=30007, 31000..=31039]);
        let addresses = ["[::]", "0.0.0.0", "127.0.0.1", "10.42.0.5", "[::1]", "[3000:1:2::1]", "[::ffff:127.0.0.1]"];
        for (proto, other) in [(Proto::Tcp, Proto::Udp), (Proto::Udp, Proto::Tcp)] {
            let carrier = hairpin.hold_for_carrier(proto, 41090);
            let second = hairpin.hold_for_carrier(proto, 41090);
            for address in addresses {
                let at = format!("{address}:41090");
                assert_eq!(refusal(&hairpin, proto, &at), Some(ErrorCode::ADDRESS_IN_USE), "{proto:?} {at}");
                assert_eq!(refusal(&hairpin, other, &at), None, "{other:?} {at}");
                assert_eq!(refusal(&hairpin, proto, &format!("{address}:41091")), None, "{proto:?} another port");
            }
            assert_eq!(dial(&hairpin, proto, "203.0.113.7:41090"), REFUSED, "a dial leads to no carrier");
            assert_eq!(dial(&hairpin, proto, "[2001:db8::1]:41090"), REFUSED);
            drop(second);
            assert_eq!(refusal(&hairpin, proto, "[::1]:41090"), Some(ErrorCode::ADDRESS_IN_USE), "one carrier left");
            drop(carrier);
            let _free = hairpin.register(proto, sa("[::]:41090")).expect("free once its carriers let it go");
        }
        // a carrier on one of the host's public ports changes nothing of where a dial there goes
        let _carrier = hairpin.hold_for_carrier(Proto::Tcp, 30001);
        assert_eq!(dial(&hairpin, Proto::Tcp, "203.0.113.7:30001"), Some(Ok(sa("203.0.113.7:30001"))));
        assert!(hairpin.ports.lock().unwrap().held.is_empty());
    }

    #[test]
    fn bindings_of_both_families_route_by_the_dialer_family() {
        let hairpin = relay(&["203.0.113.7", "2001:db8::1"], "");
        let v4 = hairpin.register(Proto::Udp, sa("0.0.0.0:41012")).unwrap();
        // `::` takes IPv4 too, so it overlaps `0.0.0.0`
        assert_eq!(refusal(&hairpin, Proto::Udp, "[::]:41012"), Some(ErrorCode::ADDRESS_IN_USE));
        let v6 = hairpin.register(Proto::Udp, sa("[::1]:41012")).unwrap();
        assert_eq!(dial(&hairpin, Proto::Udp, "203.0.113.7:41012"), Some(Ok(sa("127.0.0.1:41012"))));
        assert_eq!(dial(&hairpin, Proto::Udp, "[2001:db8::1]:41012"), Some(Ok(sa("[::1]:41012"))));
        drop(v6);
        assert_eq!(dial(&hairpin, Proto::Udp, "[::ffff:203.0.113.7]:41012"), Some(Ok(sa("[::ffff:127.0.0.1]:41012"))));
        drop(v4);
        assert_eq!(dial(&hairpin, Proto::Udp, "203.0.113.7:41012"), REFUSED);
        assert_eq!(dial(&hairpin, Proto::Udp, "[::ffff:203.0.113.7]:41012"), REFUSED);
    }

    #[test]
    fn a_concrete_ipv6_bind_is_dialed_directly_from_an_ipv4_spelling() {
        let hairpin = relay(&["203.0.113.7"], "");
        for proto in [Proto::Tcp, Proto::Udp] {
            let pinned_v6 = hairpin.register(proto, sa("[::1]:41013")).unwrap();
            assert_eq!(dial(&hairpin, proto, "203.0.113.7:41013"), Some(Ok(sa("[::1]:41013"))));
            assert_eq!(dial(&hairpin, proto, "[::ffff:203.0.113.7]:41013"), Some(Ok(sa("[::1]:41013"))));
            drop(pinned_v6);
            assert_eq!(dial(&hairpin, proto, "203.0.113.7:41013"), REFUSED);
        }
    }

    #[test]
    fn an_ipv4_spelling_over_two_distinct_ipv6_routes_is_refused_as_ambiguous() {
        let hairpin = relay(&["203.0.113.7"], "");
        let any_v6 = hairpin.register(Proto::Udp, sa("[::]:41016")).unwrap();
        assert_eq!(refusal(&hairpin, Proto::Udp, "[::1]:41016"), Some(ErrorCode::ADDRESS_IN_USE), "`::` holds `::1`");
        assert_eq!(dial(&hairpin, Proto::Udp, "203.0.113.7:41016"), Some(Ok(sa("127.0.0.1:41016"))));
        drop(any_v6);
        let _loopback = hairpin.register(Proto::Udp, sa("[::1]:41016")).unwrap();
        let other = hairpin.register(Proto::Udp, sa("[3000:1:2::1]:41016")).unwrap();
        assert_eq!(dial(&hairpin, Proto::Udp, "203.0.113.7:41016"), REFUSED);
        drop(other);
        assert_eq!(dial(&hairpin, Proto::Udp, "203.0.113.7:41016"), Some(Ok(sa("[::1]:41016"))));
    }

    #[test]
    fn a_route_carries_a_lease_that_ends_with_its_binding() {
        let hairpin = relay(&["203.0.113.7"], "");
        let bound = hairpin.register(Proto::Udp, sa("0.0.0.0:41014")).unwrap();
        let route = hairpin.own_route(Proto::Udp, sa("203.0.113.7:41014")).unwrap().unwrap();
        let lease = route.lease.expect("a route onto a relay socket carries a lease");
        assert_eq!(route.dial, sa("127.0.0.1:41014"));
        assert!(hairpin.is_live(&lease));
        assert_eq!(hairpin.own_route(Proto::Udp, sa("198.51.100.1:53")), None);
        drop(bound);
        assert!(!hairpin.is_live(&lease));

        let rebound = hairpin.register(Proto::Udp, sa("0.0.0.0:41014")).unwrap();
        assert!(!hairpin.is_live(&lease), "a later binding of the same port is another socket");
        let fresh = hairpin.own_route(Proto::Udp, sa("203.0.113.7:41014")).unwrap().unwrap().lease.unwrap();
        assert!(hairpin.is_live(&fresh));
        assert_ne!(fresh, lease);
        drop(rebound);
        assert!(!hairpin.is_live(&fresh));
    }

    #[test]
    fn the_registry_frees_a_port_when_its_last_binding_drops() {
        let hairpin = relay(&["203.0.113.7"], "");
        let bound: Vec<BoundPort> = ["0.0.0.0:41020", "[::1]:41020", "127.0.0.1:41021", "[::1]:41021"]
            .map(|bound| hairpin.register(Proto::Udp, sa(bound)).unwrap())
            .into();
        assert_eq!(refusal(&hairpin, Proto::Udp, "0.0.0.0:41020"), Some(ErrorCode::ADDRESS_IN_USE), "one `0.0.0.0`");
        assert_eq!(hairpin.ports.lock().unwrap().held.len(), 2);
        drop(bound);
        assert!(hairpin.ports.lock().unwrap().held.is_empty());
    }

    #[test]
    fn without_own_addresses_everything_is_left_to_the_policy() {
        let hairpin = Hairpin::new(Vec::new(), Vec::new());
        let _bound = hairpin.register(Proto::Tcp, sa("0.0.0.0:41030")).unwrap();
        for t in ["127.0.0.1:41030", "[::1]:41030", "198.51.100.1:41030", "[3000:1::1]:41030", "[fe80::1]:41030"] {
            assert_eq!(dial(&hairpin, Proto::Tcp, t), None, "{t}");
        }
        for a in ["127.0.0.1:41030", "[::1]:41030", "[::ffff:127.0.0.1]:41030"] {
            assert_eq!(hairpin.public_spelling(sa(a)), sa(a));
        }
    }

    #[test]
    fn a_loopback_source_is_spelled_as_the_relay_public_address() {
        let hairpin = relay(&["203.0.113.7"], "");
        assert_eq!(hairpin.public_spelling(sa("127.0.0.1:41005")), sa("203.0.113.7:41005"));
        assert_eq!(hairpin.public_spelling(sa("[::ffff:127.0.0.1]:41005")), sa("[::ffff:203.0.113.7]:41005"));
        assert_eq!(hairpin.public_spelling(sa("[::1]:41005")), sa("[::ffff:203.0.113.7]:41005"));
        assert_eq!(hairpin.public_spelling(sa("198.51.100.1:53")), sa("198.51.100.1:53"));

        let with_ipv6 = relay(&["203.0.113.7", "2001:db8::1"], "");
        assert_eq!(with_ipv6.public_spelling(sa("[::ffff:127.0.0.1]:41005")), sa("[::ffff:203.0.113.7]:41005"));
        assert_eq!(with_ipv6.public_spelling(sa("[::1]:41005")), sa("[2001:db8::1]:41005"));
    }

    // Two sessions whose UDP sockets are bound to [::], on a relay holding IPv6: an app that matches replies by
    // address (STUN, uTP, a DHT) needs the reply to come from the address it dialed.
    #[test]
    fn a_reply_comes_from_the_address_the_sender_dialed() {
        let hairpin = relay(&["203.0.113.7"], "30000001000200000000000000000001 01 40 00 80 lo");
        // as the relay binds one for a client: Windows keeps an IPv6 socket to IPv6 unless told otherwise
        let both_families = || {
            let socket = socket2::Socket::new(socket2::Domain::IPV6, socket2::Type::DGRAM, None).unwrap();
            socket.set_only_v6(false).unwrap();
            socket.bind(&SocketAddr::from((Ipv6Addr::UNSPECIFIED, 0)).into()).unwrap();
            std::net::UdpSocket::from(socket)
        };
        let (a, b) = (both_families(), both_families());
        let _a_bound = hairpin.register(Proto::Udp, a.local_addr().unwrap()).unwrap();
        let _b_bound = hairpin.register(Proto::Udp, b.local_addr().unwrap()).unwrap();
        // the relay's route, then the source the receiving app is told
        let pass = |from: &std::net::UdpSocket, to: &std::net::UdpSocket, target: SocketAddr| {
            // an IPv6 socket takes an IPv4 destination in its IPv4-mapped spelling on every system, and macOS only so
            let dial = match hairpin.own_route(Proto::Udp, target).unwrap().unwrap().dial {
                SocketAddr::V4(v4) => SocketAddr::from((v4.ip().to_ipv6_mapped(), v4.port())),
                v6 => v6,
            };
            from.send_to(b"x", dial).unwrap();
            to.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
            let (_, source) = to.recv_from(&mut [0; 8]).unwrap();
            hairpin.public_spelling(source)
        };
        let b_port = b.local_addr().unwrap().port();
        for (dialed, reply_from) in [
            ("203.0.113.7", "[::ffff:203.0.113.7]"),
            ("[::ffff:203.0.113.7]", "[::ffff:203.0.113.7]"),
            ("[3000:1:2::1]", "[3000:1:2::1]"),
        ] {
            let a_as_b_sees_it = pass(&a, &b, sa(&format!("{dialed}:{b_port}")));
            let reply = pass(&b, &a, a_as_b_sees_it);
            assert_eq!(reply, sa(&format!("{reply_from}:{b_port}")), "a reply to {dialed}");
        }
    }

    #[test]
    fn the_own_addresses_are_the_given_ones_then_the_public_ones_the_kernel_lists() {
        assert_eq!(Hairpin::new(vec![ip("203.0.113.7")], Vec::new()).own_addresses(), [ip("203.0.113.7")]);
        let read = relay(&["203.0.113.7", "3000:4::1"], IF_INET6).own_addresses();
        assert_eq!(read, ["203.0.113.7", "3000:4::1", "3000:1:2::5", "3000:1:3::aa", "3000:5::7"].map(ip));
    }

    #[test]
    fn kernel_lines() {
        let kernel = parse_if_inet6(IF_INET6).unwrap();
        let six = |s: &str| s.parse::<Ipv6Addr>().unwrap();
        assert_eq!(
            kernel,
            [("3000:1:2::5", 64), ("3000:1:3::aa", 128), ("3000:4::1", 48), ("fd00::1", 64), ("3000:5::7", 64)]
                .map(|(a, l)| (six(a), l))
        );
        let own = Own::new(&[], &kernel);
        assert_eq!(own.addresses, ["3000:1:2::5", "3000:1:3::aa", "3000:4::1", "3000:5::7"].map(ip));
        assert_eq!(
            own.links,
            [("3000:1:2::5", 64), ("3000:1:3::aa", 64), ("3000:4::1", 48), ("3000:5::7", 64)].map(|(a, l)| (six(a), l))
        );
    }

    #[test]
    fn a_missing_kernel_list_is_no_ipv6_and_a_garbled_one_an_error() {
        assert!(read_if_inet6(Path::new("/nonexistent/if_inet6")).unwrap().is_empty());
        assert!(parse_if_inet6("").unwrap().is_empty());
        // a folder read as a file: Windows, where the list is no file, says of it that it is not there
        if cfg!(not(windows)) {
            assert!(read_if_inet6(&std::env::temp_dir()).is_err(), "a path that cannot be read is an error");
            let unread = Hairpin::new(Vec::new(), Vec::new()).watch(std::env::temp_dir());
            assert!(unread.is_err(), "so is a first read that fails");
        }
        for garbled in [
            "3000 06 40 00 80 eth0",
            "30000001000200000000000000000005 06 zz 00 80 eth0",
            "30000001000200000000000000000005 06 81 00 80 eth0",
            "30000001000200000000000000000005 06 40 00 80",
        ] {
            assert!(parse_if_inet6(garbled).is_err(), "{garbled:?} should be an error");
        }
    }

    #[test]
    fn an_own_ipv6_link_is_refused_but_for_a_held_port_on_an_own_address() {
        let hairpin = relay(&["203.0.113.7"], IF_INET6);
        assert_eq!(dial(&hairpin, Proto::Tcp, "[3000:1:2::5]:22"), REFUSED, "an own address");
        assert_eq!(dial(&hairpin, Proto::Tcp, "[3000:1:2::9]:443"), REFUSED, "a neighbour on the own /64");
        assert_eq!(dial(&hairpin, Proto::Tcp, "[3000:1:3::bb]:443"), REFUSED, "a /128 counts as its /64");
        assert_eq!(dial(&hairpin, Proto::Tcp, "[3000:4:0:ffff::1]:443"), REFUSED, "the on-link /48");
        assert_eq!(dial(&hairpin, Proto::Tcp, "[3000:5::9]:443"), REFUSED, "an address still being checked");

        let _v6 = hairpin.register(Proto::Tcp, sa("[::]:41020")).unwrap();
        let _v4 = hairpin.register(Proto::Tcp, sa("0.0.0.0:41021")).unwrap();
        assert_eq!(dial(&hairpin, Proto::Tcp, "[3000:1:2::5]:41020"), Some(Ok(sa("[::1]:41020"))));
        assert_eq!(dial(&hairpin, Proto::Tcp, "[3000:1:2::9]:41020"), REFUSED);
        assert_eq!(dial(&hairpin, Proto::Tcp, "203.0.113.7:41021"), Some(Ok(sa("127.0.0.1:41021"))));
        for t in ["[3000:1:4::9]:443", "[3000:9::1]:443", "[fd00::2]:443"] {
            assert_eq!(dial(&hairpin, Proto::Tcp, t), None, "{t} is the policy's to decide");
        }
    }

    #[test]
    fn an_address_is_own_exactly_when_the_relay_routes_it_itself() {
        let hairpin = relay(&["203.0.113.7"], IF_INET6);
        let _held = hairpin.register(Proto::Tcp, sa("0.0.0.0:41040")).unwrap();
        for target in [
            "203.0.113.7:41040",
            "203.0.113.7:22",
            "[::ffff:203.0.113.7]:443",
            "[2002:cb00:7107::1]:443",
            "[3000:1:2::5]:443",
            "[3000:1:2::9]:443",
            "[3000:4:0:ffff::1]:443",
            "198.51.100.1:41040",
            "127.0.0.1:41040",
            "[3000:1:4::9]:443",
            "[fd00::2]:443",
        ] {
            let routed = hairpin.own_route(Proto::Tcp, sa(target)).is_some();
            assert_eq!(hairpin.is_own(sa(target).ip()), routed, "{target}");
        }
        assert!(hairpin.is_own(ip("203.0.113.7")) && !hairpin.is_own(ip("198.51.100.1")));
    }

    #[test]
    fn is_own_and_own_route_agree_on_every_spelling_and_every_link() {
        // the kernel's list above, and a 6to4 address that holds the public IPv4 address 11.0.0.7, which the relay then
        // counts as its own too
        let kernel = format!("{IF_INET6}20020b0000070000000000000000000a 06 30 00 80    eth0\n");
        let hairpin = Hairpin::new(
            ["203.0.113.7", "2001:db8::7", "::ffff:192.0.2.77"].iter().map(|s| ip(s)).collect(),
            vec![30000..=30103, 31000..=31039],
        );
        hairpin.take_kernel_list(&kernel);
        let _held = hairpin.register(Proto::Tcp, sa("0.0.0.0:41040")).unwrap();
        let _held_udp = hairpin.register(Proto::Udp, sa("[::]:41041")).unwrap();

        let mut addresses: Vec<IpAddr> = Vec::new();
        for v4 in ["203.0.113.7", "192.0.2.77", "11.0.0.7", "198.51.100.1", "127.0.0.1", "0.0.0.0", "8.8.8.8"] {
            let v4: Ipv4Addr = v4.parse().unwrap();
            let [a, b, c, d] = v4.octets();
            let (high, low) = (u16::from_be_bytes([a, b]), u16::from_be_bytes([c, d]));
            addresses.push(IpAddr::V4(v4));
            for segments in [
                [0, 0, 0, 0, 0, 0xffff, high, low],
                [0, 0, 0, 0, 0, 0, high, low],
                [0, 0, 0, 0, 0xffff, 0, high, low],
                [0x64, 0xff9b, 0, 0, 0, 0, high, low],
                [0x2002, high, low, 0, 0, 0, 0, 1],
                [0x2002, high, low, 0xffff, 1, 2, 3, 4],
                // near misses: NAT64's local-use prefix and a mapped spelling with a stray bit
                [0x64, 0xff9b, 1, 0, 0, 0, high, low],
                [0, 0, 0, 0, 1, 0xffff, high, low],
            ] {
                addresses.push(IpAddr::V6(Ipv6Addr::from(segments)));
            }
        }
        for v6 in [
            "2001:db8::7", "2001:db8::8", "3000:1:2::5", "3000:1:2::9", "3000:1:2:0:ffff::1", "3000:1:3::aa",
            "3000:1:3::bb", "3000:1:3:1::1", "3000:4::1", "3000:4:0:ffff::1", "3000:4:ffff::1", "3000:5::7",
            "3000:5::9", "fd00::1", "fd00::2", "fe80::1", "::1", "::", "2002:b00:7::1", "2002:b00:8::1",
        ] {
            addresses.push(ip(v6));
        }
        // a fixed walk through the whole address space, and through each own link's prefix
        let mut state: u128 = 0x9e37_79b9_7f4a_7c15_f39c_c060_5ced_c834;
        let mut next = || {
            state = state.wrapping_mul(0x2360_ed05_1fc6_5da4_4385_df64_9fcc_f645).wrapping_add(1442695040888963407);
            state
        };
        for _ in 0..4000 {
            let bits = next();
            addresses.push(IpAddr::V6(Ipv6Addr::from_bits(bits)));
            addresses.push(IpAddr::V4(Ipv4Addr::from_bits((bits >> 64) as u32)));
            for (net, length) in [("3000:1:2::", 64), ("3000:1:3::", 64), ("3000:4::", 48), ("2002:b00:7::", 48)] {
                let net = net.parse::<Ipv6Addr>().unwrap().to_bits();
                let host = next() & (u128::MAX >> length);
                addresses.push(IpAddr::V6(Ipv6Addr::from_bits(net | host)));
            }
        }
        let (mut own, mut checked) = (0, 0);
        for &address in &addresses {
            for proto in [Proto::Tcp, Proto::Udp, Proto::Other(47)] {
                for port in [0, 22, 30000, 31039, 41040, 41041, 61000] {
                    let target = SocketAddr::new(address, port);
                    let routed = hairpin.own_route(proto, target).is_some();
                    assert_eq!(hairpin.is_own(address), routed, "{proto:?} {target}");
                    own += usize::from(routed);
                    checked += 1;
                }
            }
        }
        assert!(own > 0 && own < checked);
        assert!(hairpin.is_own(ip("11.0.0.7")), "the IPv4 address a kernel's 6to4 address holds");
    }

    #[test]
    fn the_kernel_reader_follows_the_list_and_ends_with_the_relay() {
        let path = std::env::temp_dir().join(format!("webvpn-hairpin-if_inet6-{}", std::process::id()));
        // a rename replaces the list at once, so a reread never sees it half written
        let put = |text: &str| {
            let next = path.with_extension("next");
            std::fs::write(&next, text).unwrap();
            std::fs::rename(&next, &path).unwrap();
        };
        put("30000001000200000000000000000005 06 40 00 80 eth0\n");
        let hairpin = Hairpin::new(Vec::new(), Vec::new());
        let reader = hairpin.watch(path.clone()).unwrap();
        assert_eq!(dial(&hairpin, Proto::Tcp, "[3000:1:2::5]:22"), REFUSED, "read at once");

        put("30000009000000000000000000000001 06 40 00 80 eth0\n");
        assert!(soon(|| dial(&hairpin, Proto::Tcp, "[3000:9::1]:22").is_some()), "a new address is read");
        assert_eq!(dial(&hairpin, Proto::Tcp, "[3000:1:2::5]:22"), None, "a removed one is gone");

        put("garbled\n");
        thread::sleep(REREAD * 3 / 2);
        assert_eq!(dial(&hairpin, Proto::Tcp, "[3000:9::1]:22"), REFUSED, "a failed reread keeps the last list");

        drop(hairpin);
        let ended = soon(|| reader.is_finished());
        std::fs::remove_file(&path).unwrap();
        assert!(ended, "the reader ends once the relay is dropped");
    }

    #[test]
    fn the_system_s_list_is_watched() {
        let hairpin = Hairpin::new(vec![ip("203.0.113.7")], Vec::new());
        hairpin.watch_kernel_ipv6().unwrap();
        // the reader's thread holds the only weak reference to the addresses
        let watched = cfg!(any(target_os = "linux", target_os = "android", target_vendor = "apple", windows));
        assert_eq!(Arc::weak_count(&hairpin.own), usize::from(watched), "a reader is running");
        let own = hairpin.own_addresses();
        assert_eq!(own[0], ip("203.0.113.7"));
        assert!(own[1..].iter().all(|&address| address.is_ipv6() && is_public(address)), "{own:?}");
    }

    // Every Android holds ::1 alone on its loopback interface.
    #[cfg(target_os = "android")]
    #[test]
    fn the_system_s_list_holds_loopback_and_the_reader_leaves_it_and_link_local_out() {
        let list = ifaddrs::list().unwrap();
        assert!(list.contains(&(Ipv6Addr::LOCALHOST, 128)), "{list:?}");
        let global: Vec<_> = list.into_iter().filter(|&(address, _)| in_global_scope(address)).collect();
        assert_eq!(ifaddrs::read().unwrap(), global);
    }

    // Every Mac holds ::1 alone and a link local address with a /64 on its loopback interface.
    #[cfg(target_os = "macos")]
    #[test]
    fn the_system_s_list_holds_loopback_and_link_local_and_the_reader_leaves_both_out() {
        let list = ifaddrs::list().unwrap();
        assert!(list.contains(&(Ipv6Addr::LOCALHOST, 128)), "{list:?}");
        assert!(list.iter().any(|&(address, length)| address.is_unicast_link_local() && length == 64), "{list:?}");
        let read = ifaddrs::read().unwrap();
        assert!(!read.iter().any(|(address, _)| address.is_loopback() || address.is_unicast_link_local()), "{read:?}");
        let global: Vec<_> = list.into_iter().filter(|&(address, _)| in_global_scope(address)).collect();
        assert_eq!(read, global);
    }

    // Every Windows computer holds ::1 alone on its loopback adapter.
    #[cfg(windows)]
    #[test]
    fn the_system_s_list_holds_loopback_and_the_reader_leaves_it_and_link_local_out() {
        let list = adapters::list().unwrap();
        println!("the system's list: {list:?}");
        assert!(list.contains(&(Ipv6Addr::LOCALHOST, 128)), "{list:?}");
        let read = adapters::read().unwrap();
        assert!(!read.iter().any(|(address, _)| address.is_loopback() || address.is_unicast_link_local()), "{read:?}");
        let global: Vec<_> = list.into_iter().filter(|&(address, _)| in_global_scope(address)).collect();
        assert_eq!(read, global);
    }

    #[cfg(any(target_vendor = "apple", target_os = "android", windows))]
    #[test]
    fn the_system_reader_keeps_what_linux_lists_with_scope_00() {
        for kept in ["3000:1:2::5", "2001:db8::1", "fd00::1", "2002:b00:7::1"] {
            assert!(in_global_scope(kept.parse().unwrap()), "{kept}");
        }
        // loopback, and the whole of fe80::/10 and fec0::/10
        for left in ["::1", "fe80::1", "fe80:4::1", "febf::1", "fec0::1", "feff::1"] {
            assert!(!in_global_scope(left.parse().unwrap()), "{left}");
        }
    }

    #[cfg(any(target_vendor = "apple", target_os = "android"))]
    #[test]
    fn a_netmask_spells_its_prefix_length() {
        for (netmask, length) in [
            ("::", 0),
            ("8000::", 1),
            ("ffff:ff80::", 25),
            ("ffff:ffff:ffff:fffe::", 63),
            ("ffff:ffff:ffff:ffff::", 64),
            ("ffff:ffff:ffff:ffff:ffff:ffff:ffff:fffe", 127),
            ("ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff", 128),
        ] {
            assert_eq!(ifaddrs::prefix_length(netmask.parse::<Ipv6Addr>().unwrap().octets()), length, "{netmask}");
        }
    }

    // A /64 netmask that stops after its last nonzero byte, at a length of 16, followed by bytes that are not its own.
    #[cfg(target_os = "macos")]
    #[test]
    fn a_netmask_is_read_to_its_length() {
        let mut bytes = [0xff_u8; 32];
        bytes[..8].copy_from_slice(&[16, 0, 0, 0, 0, 0, 0, 0]);
        for (length, prefix) in [(16, 64), (28, 128)] {
            bytes[0] = length;
            // SAFETY: `bytes` holds more bytes than its first byte names.
            let netmask = unsafe { ifaddrs::sockaddr_in6(bytes.as_ptr().cast()) };
            assert_eq!(ifaddrs::prefix_length(netmask.sin6_addr.s6_addr), prefix, "a length of {length}");
        }
    }
}
