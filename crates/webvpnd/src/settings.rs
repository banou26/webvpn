use std::env::VarError;
use std::fmt::Display;
use std::net::{IpAddr, Ipv4Addr};
#[cfg(target_os = "linux")]
use std::ops::RangeInclusive;
use std::path::PathBuf;
use std::str::FromStr;
use std::time::Duration;

use anyhow::{anyhow, bail, Result};
#[cfg(target_os = "linux")]
use webvpn_server::tun::{Ipv4Pool, PortBlocks};
use webvpn_server::{Basic, Config, Dns};

/// Everything the program is set up with, read from the `WEBVPN_` environment variables by [`Settings::from_env`].
/// It is not `Debug`, so a credential cannot reach a log through it.
#[derive(Clone)]
pub struct Settings {
    /// The address both carriers bind.
    pub address: IpAddr,
    /// The UDP port of the WebTransport carrier.
    pub webtransport_port: u16,
    /// The TCP port of the WebSocket carrier.
    pub websocket_port: u16,
    /// The address of the plain HTTP listener for `/health`, `/ready`, `/metrics` and `/cert-hash`.
    pub http_address: IpAddr,
    pub http_port: u16,
    /// The PEM certificate chain and its private key, or `None` for a self-signed certificate.
    pub certificate: Option<CertificateFiles>,
    /// How often the certificate files are read again, or a new self-signed certificate is made.
    pub renew: Duration,
    /// The relay's settings apart from its policy, with the defaults of `Config` where no variable sets them.
    pub config: Config,
    /// Whether the public IPv4 address the host sends from is one of the relay's own, and a public one the carriers
    /// bind: when no variable names any, and clients reach public addresses only.
    pub find_own_ipv4: bool,
    /// Whether the relay reads its own global IPv6 addresses from the system, see `Relay::watch_own_ipv6`.
    pub watch_own_ipv6: bool,
    /// The ceilings and egress rules of the default policy.
    pub policy: Basic,
    /// The credentials a client may present. Empty for a relay open to every client.
    pub credentials: Vec<String>,
    /// How long a stop leaves open sessions before it closes them.
    pub drain: Duration,
    /// The TUN device IP tunnels go through, or `None` for a relay without tunnels.
    #[cfg(target_os = "linux")]
    pub ip_tunnel: Option<IpTunnel>,
}

/// The TUN device a relay's IP tunnels go through, which the setup step made for the relay's user.
#[cfg(target_os = "linux")]
#[derive(Debug, Clone)]
pub struct IpTunnel {
    /// The device's name.
    pub device: String,
    /// The device's network, from which each tunnel is given an address.
    pub pool: Ipv4Pool,
    /// The tunnels' public ports, or `None` for none.
    pub ports: Option<PortBlocks>,
}

/// The paths of a PEM certificate chain and of its private key.
#[derive(Debug, Clone)]
pub struct CertificateFiles {
    pub cert: PathBuf,
    pub key: PathBuf,
}

impl Settings {
    /// The settings from the process's environment. See [`Settings::parse`].
    pub fn from_env() -> Result<Self> {
        Self::parse(|name| std::env::var(name))
    }

    /// The settings from `var`, which looks a variable up as `std::env::var` does. A variable that is not set takes
    /// its default. A value that does not parse, or a certificate without its key or a key without its certificate,
    /// is an error that names the variable and never repeats its value.
    pub fn parse(var: impl Fn(&str) -> Result<String, VarError>) -> Result<Self> {
        let vars = Vars(var);
        let certificate = match (vars.get("WEBVPN_CERT")?, vars.get("WEBVPN_KEY")?) {
            (Some(cert), Some(key)) => Some(CertificateFiles { cert: cert.into(), key: key.into() }),
            (None, None) => None,
            _ => bail!("WEBVPN_CERT and WEBVPN_KEY go together: set both, or neither for a self-signed certificate"),
        };
        // a browser takes a self-signed one for 14 days
        let renew = Duration::from_secs(if certificate.is_some() { 60 } else { 7 * 24 * 60 * 60 });
        #[cfg(not(target_os = "linux"))]
        vars.refuse_ip_tunnels()?;
        let defaults = Config::default();
        let config = Config {
            listen: vars.or("WEBVPN_LISTEN", defaults.listen)?,
            // an endpoint only: the host's own resolver, or a server inside its network, would give every client the
            // names of the host's network
            dns: vars.dns_endpoint()?,
            max_sockets_per_session: vars.or("WEBVPN_MAX_SOCKETS_PER_SESSION", defaults.max_sockets_per_session)?,
            max_held_upload_bytes: vars.held_upload(defaults.max_held_upload_bytes)?,
            own_addresses: vars.list("WEBVPN_OWN_ADDRESSES")?,
            #[cfg(target_os = "linux")]
            max_tunnel_packets_per_second: vars.tunnel_packets(defaults.max_tunnel_packets_per_second)?,
            #[cfg(target_os = "linux")]
            max_tunnels_per_session: vars.tunnels_per_session(defaults.max_tunnels_per_session)?,
            #[cfg(target_os = "linux")]
            other_public_ports: vars.other_ports(vars.port_blocks()?)?,
            ..defaults
        };
        let basic = Basic::default();
        let policy = Basic {
            max_sessions: vars.or("WEBVPN_MAX_SESSIONS", basic.max_sessions)?,
            max_sockets: vars.or("WEBVPN_MAX_SOCKETS", basic.max_sockets)?,
            allow_private_targets: vars.or("WEBVPN_ALLOW_PRIVATE_TARGETS", basic.allow_private_targets)?,
            min_bind_port: vars.or("WEBVPN_MIN_BIND_PORT", basic.min_bind_port)?,
            ..basic
        };
        // where clients may reach the host's network, that holds its programs and its neighbours at any address
        let public_only = !policy.allow_private_targets;
        let settings = Self {
            address: vars.or("WEBVPN_ADDRESS", Ipv4Addr::UNSPECIFIED.into())?,
            webtransport_port: vars.or("WEBVPN_WEBTRANSPORT_PORT", 4433)?,
            websocket_port: vars.or("WEBVPN_WEBSOCKET_PORT", 8443)?,
            http_address: vars.or("WEBVPN_HTTP_ADDRESS", Ipv4Addr::LOCALHOST.into())?,
            http_port: vars.or("WEBVPN_HTTP_PORT", 8080)?,
            certificate,
            renew,
            find_own_ipv4: public_only && vars.get("WEBVPN_OWN_ADDRESSES")?.is_none(),
            watch_own_ipv6: vars.or("WEBVPN_WATCH_OWN_IPV6", public_only)?,
            policy,
            credentials: vars.list("WEBVPN_CREDENTIALS")?,
            drain: Duration::from_secs(vars.or("WEBVPN_DRAIN_SECONDS", 5)?),
            #[cfg(target_os = "linux")]
            ip_tunnel: vars.ip_tunnel(&config)?,
            config,
        };
        // The node sends each new TCP and UDP packet on a public port to a tunnel, whatever listens there, and the
        // relay dials a client's TCP connection to its own IPv4 address on any of them from the node.
        #[cfg(target_os = "linux")]
        {
            let own = [
                ("WEBVPN_WEBTRANSPORT_PORT", settings.webtransport_port),
                ("WEBVPN_WEBSOCKET_PORT", settings.websocket_port),
                ("WEBVPN_HTTP_PORT", settings.http_port),
            ];
            let blocks = settings.ip_tunnel.as_ref().and_then(|tunnel| tunnel.ports);
            let ranges = blocks.map(|blocks| (IP_TUNNEL_VARIABLES[4], blocks.first..=blocks.last));
            let others = settings.config.other_public_ports.iter().map(|range| (IP_TUNNEL_VARIABLES[6], range.clone()));
            for (ports, range) in ranges.into_iter().chain(others) {
                if let Some((name, _)) = own.iter().find(|&&(_, port)| range.contains(&port)) {
                    bail!("{ports} holds {name}, which the node sends to a tunnel: move the range clear of it");
                }
                if *range.start() < settings.policy.min_bind_port {
                    bail!("{ports} starts under WEBVPN_MIN_BIND_PORT, where no tunnel is given a port");
                }
            }
            // the relay drops a tunnel's packet from a public port not its own, and a client is told only its own
            if blocks.is_some_and(|blocks| blocks.last >= 49152) {
                bail!(
                    "WEBVPN_IP_PORTS reaches 49152, where a client's stack takes the ports of its own connections: \
                     end the range under 49152"
                );
            }
        }
        Ok(settings)
    }
}

/// The settings of IP tunnels, which only Linux has.
const IP_TUNNEL_VARIABLES: [&str; 7] = [
    "WEBVPN_IP_DEVICE",
    "WEBVPN_IP_POOL",
    "WEBVPN_MAX_TUNNEL_PACKETS_PER_SECOND",
    "WEBVPN_MAX_TUNNELS_PER_SESSION",
    "WEBVPN_IP_PORTS",
    "WEBVPN_IP_PORTS_PER_TUNNEL",
    "WEBVPN_IP_OTHER_PORTS",
];

struct Vars<F>(F);

impl<F: Fn(&str) -> Result<String, VarError>> Vars<F> {
    fn get(&self, name: &str) -> Result<Option<String>> {
        match (self.0)(name) {
            Ok(value) => Ok(Some(value)),
            Err(VarError::NotPresent) => Ok(None),
            Err(VarError::NotUnicode(_)) => Err(anyhow!("{name} is not valid text")),
        }
    }

    /// The value parsed, or `None` when the variable is not set.
    fn parsed<T: FromStr>(&self, name: &str) -> Result<Option<T>>
    where
        T::Err: Display,
    {
        self.get(name)?
            .map(|value| value.parse().map_err(|error| anyhow!("{name} does not parse: {error}")))
            .transpose()
    }

    /// The value parsed, or `default` when the variable is not set.
    fn or<T: FromStr>(&self, name: &str, default: T) -> Result<T>
    where
        T::Err: Display,
    {
        Ok(self.parsed(name)?.unwrap_or(default))
    }

    /// The endpoint lookups go to, or `None` for a relay that looks up no names. With anything but a web address every
    /// lookup would fail.
    fn dns_endpoint(&self) -> Result<Option<Dns>> {
        let name = "WEBVPN_DNS_UPSTREAM";
        let Some(url) = self.get(name)?.filter(|url| !url.trim().is_empty()) else { return Ok(None) };
        let start = url.trim_start().to_ascii_lowercase();
        if !["https://", "http://"].iter().any(|scheme| start.starts_with(scheme)) {
            bail!("{name} is no web address: give a DNS over HTTPS endpoint, such as https://dns.example/dns-query");
        }
        Ok(Some(Dns::Https(url)))
    }

    /// The relay's budget for held upload, above 0: at 0, a WebTransport session's uploads would never be granted
    /// more than one stream window, and a WebSocket session's socket streams would be reset whenever they held
    /// anything.
    fn held_upload(&self, default: u64) -> Result<u64> {
        let name = "WEBVPN_MAX_HELD_UPLOAD_BYTES";
        match self.or(name, default)? {
            0 => bail!("{name} is 0, which would reset uploads that wait at all: set the bytes the host can spare"),
            budget => Ok(budget),
        }
    }

    /// The ceiling on a tunnel's packets a second, where 0 lifts it.
    #[cfg(target_os = "linux")]
    fn tunnel_packets(&self, default: Option<u32>) -> Result<Option<u32>> {
        let ceiling = self.or(IP_TUNNEL_VARIABLES[2], default.unwrap_or(0))?;
        Ok((ceiling > 0).then_some(ceiling))
    }

    /// The tunnels one session may hold, at least 1: 0 would refuse every tunnel the relay offers.
    #[cfg(target_os = "linux")]
    fn tunnels_per_session(&self, default: usize) -> Result<usize> {
        let name = IP_TUNNEL_VARIABLES[3];
        match self.or(name, default)? {
            0 => bail!("{name} is 0: a relay without tunnels leaves {} unset", IP_TUNNEL_VARIABLES[0]),
            tunnels => Ok(tunnels),
        }
    }

    #[cfg(not(target_os = "linux"))]
    fn refuse_ip_tunnels(&self) -> Result<()> {
        for name in IP_TUNNEL_VARIABLES {
            if self.get(name)?.is_some() {
                bail!("{name} is set, but IP tunnels need Linux");
            }
        }
        Ok(())
    }

    #[cfg(target_os = "linux")]
    fn ip_tunnel(&self, config: &Config) -> Result<Option<IpTunnel>> {
        let [device, pool, _, _, ports, ..] = IP_TUNNEL_VARIABLES;
        let blocks = self.port_blocks()?;
        if blocks.is_some() && !config.own_addresses.iter().any(IpAddr::is_ipv4) {
            bail!("{ports} needs the relay's public IPv4 address in WEBVPN_OWN_ADDRESSES, which tunnels are told");
        }
        match (self.get(device)?, self.parsed(pool)?) {
            (Some(device), Some(pool)) => Ok(Some(IpTunnel { device, pool, ports: blocks })),
            (Some(_), None) => bail!("{device} is set without {pool}: set the device's network, such as 198.18.0.0/28"),
            (None, Some(_)) => bail!("{pool} is set without {device}: set both for IP tunnels, or neither"),
            (None, None) if blocks.is_some() => bail!("{ports} is set without {device}"),
            (None, None) => Ok(None),
        }
    }

    /// The tunnels' public ports: a range written `first-last`, in blocks of a number of ports, 8 by default.
    #[cfg(target_os = "linux")]
    fn port_blocks(&self) -> Result<Option<PortBlocks>> {
        let [_, _, _, _, name, per_tunnel, _] = IP_TUNNEL_VARIABLES;
        let per_tunnel = self.or(per_tunnel, 8u16)?;
        let Some(range) = self.get(name)? else { return Ok(None) };
        let Some((first, last)) = port_range(&range) else {
            bail!("{name} does not parse: write a range of ports from 1 to 65535 as first-last, such as 20000-20103");
        };
        if per_tunnel == 0 || u32::from(per_tunnel) > u32::from(last - first) + 1 {
            bail!("{} is 0 or more than the ports of {name}", IP_TUNNEL_VARIABLES[5]);
        }
        Ok(Some(PortBlocks { first, last, per_tunnel }))
    }

    /// The public ports of the host's other relays: ranges written `first-last`, separated by commas, each clear of
    /// `own`, this relay's public ports, and under 49152 as those are.
    #[cfg(target_os = "linux")]
    fn other_ports(&self, own: Option<PortBlocks>) -> Result<Vec<RangeInclusive<u16>>> {
        let name = IP_TUNNEL_VARIABLES[6];
        let Some(value) = self.get(name)?.filter(|value| !value.trim().is_empty()) else { return Ok(Vec::new()) };
        let ranges: Option<Vec<_>> =
            value.split(',').map(|item| port_range(item.trim()).map(|(first, last)| first..=last)).collect();
        let Some(ranges) = ranges else {
            bail!(
                "{name} does not parse: write ranges of ports from 1 to 65535 as first-last, separated by commas, such \
                 as 20000-20999,21000-21999"
            );
        };
        let overlaps =
            |own: PortBlocks| ranges.iter().any(|range| own.first <= *range.end() && *range.start() <= own.last);
        if own.is_some_and(overlaps) {
            bail!("{name} overlaps {}: give each relay of the host a range of its own", IP_TUNNEL_VARIABLES[4]);
        }
        if ranges.iter().any(|range| *range.end() >= 49152) {
            bail!(
                "{name} reaches 49152, where a client's stack takes the ports of its own connections: no relay's \
                 public ports reach it"
            );
        }
        Ok(ranges)
    }

    /// The comma separated items, each trimmed and parsed. Not set, or set to nothing, is no item. An empty item is
    /// an error, so a stray comma never stands for an empty credential.
    fn list<T: FromStr>(&self, name: &str) -> Result<Vec<T>>
    where
        T::Err: Display,
    {
        let Some(value) = self.get(name)?.filter(|value| !value.trim().is_empty()) else {
            return Ok(Vec::new());
        };
        value
            .split(',')
            .map(|item| match item.trim() {
                "" => Err(anyhow!("{name} does not parse: an item is empty")),
                item => item.parse().map_err(|error| anyhow!("{name} does not parse: {error}")),
            })
            .collect()
    }
}

/// The first and last port of `text`, written `first-last`, from 1 to 65535.
#[cfg(target_os = "linux")]
fn port_range(text: &str) -> Option<(u16, u16)> {
    let (first, last) = text.split_once('-')?;
    let (first, last): (u16, u16) = (first.parse().ok()?, last.parse().ok()?);
    (0 < first && first <= last).then_some((first, last))
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use std::ffi::OsString;

    use super::*;

    fn parse(vars: &[(&str, &str)]) -> Result<Settings> {
        let vars: HashMap<_, _> = vars.iter().map(|&(name, value)| (name.to_owned(), value.to_owned())).collect();
        Settings::parse(|name| vars.get(name).cloned().ok_or(VarError::NotPresent))
    }

    fn refusal(vars: &[(&str, &str)]) -> String {
        match parse(vars) {
            Ok(_) => panic!("{vars:?} was taken"),
            Err(error) => error.to_string(),
        }
    }

    #[test]
    fn nothing_set_gives_the_defaults() {
        let settings = parse(&[]).unwrap();
        assert_eq!(settings.address, IpAddr::from([0, 0, 0, 0]));
        assert_eq!((settings.webtransport_port, settings.websocket_port), (4433, 8443));
        assert_eq!((settings.http_address, settings.http_port), (IpAddr::from([127, 0, 0, 1]), 8080));
        assert!(settings.certificate.is_none());
        assert_eq!(settings.renew, Duration::from_secs(7 * 24 * 60 * 60));
        let config = Config::default();
        assert_eq!(settings.config.listen, config.listen);
        assert_eq!(settings.config.dns, None);
        assert_eq!(settings.config.max_sockets_per_session, config.max_sockets_per_session);
        assert_eq!(settings.config.max_held_upload_bytes, 1 << 30);
        assert!(settings.config.own_addresses.is_empty());
        assert!(settings.find_own_ipv4 && settings.watch_own_ipv6);
        let basic = Basic::default();
        assert_eq!(
            (settings.policy.max_sessions, settings.policy.max_sockets, settings.policy.min_bind_port),
            (basic.max_sessions, basic.max_sockets, basic.min_bind_port)
        );
        assert!(!settings.policy.allow_private_targets);
        assert!(settings.credentials.is_empty());
        assert_eq!(settings.drain, Duration::from_secs(5));
        #[cfg(target_os = "linux")]
        assert!(settings.ip_tunnel.is_none());
        assert_eq!(settings.config.max_tunnel_packets_per_second, config.max_tunnel_packets_per_second);
        assert_eq!(settings.config.max_tunnels_per_session, config.max_tunnels_per_session);
    }

    #[test]
    fn every_variable_is_read() {
        let settings = parse(&[
            ("WEBVPN_ADDRESS", "::"),
            ("WEBVPN_WEBTRANSPORT_PORT", "443"),
            ("WEBVPN_WEBSOCKET_PORT", "444"),
            ("WEBVPN_HTTP_ADDRESS", "0.0.0.0"),
            ("WEBVPN_HTTP_PORT", "9000"),
            ("WEBVPN_CERT", "/certs/chain.pem"),
            ("WEBVPN_KEY", "/certs/key.pem"),
            ("WEBVPN_OWN_ADDRESSES", "203.0.113.7, 2001:db8::7"),
            ("WEBVPN_WATCH_OWN_IPV6", "false"),
            ("WEBVPN_LISTEN", "false"),
            ("WEBVPN_DNS_UPSTREAM", "https://dns.example/dns-query"),
            ("WEBVPN_MAX_SOCKETS_PER_SESSION", "12"),
            ("WEBVPN_MAX_HELD_UPLOAD_BYTES", "4294967296"),
            ("WEBVPN_MAX_SESSIONS", "3"),
            ("WEBVPN_MAX_SOCKETS", "30"),
            ("WEBVPN_ALLOW_PRIVATE_TARGETS", "true"),
            ("WEBVPN_MIN_BIND_PORT", "2000"),
            ("WEBVPN_CREDENTIALS", "first,second "),
            ("WEBVPN_DRAIN_SECONDS", "20"),
        ])
        .unwrap();
        assert_eq!(settings.address, "::".parse::<IpAddr>().unwrap());
        assert_eq!((settings.webtransport_port, settings.websocket_port), (443, 444));
        assert_eq!((settings.http_address, settings.http_port), (IpAddr::from([0, 0, 0, 0]), 9000));
        let files = settings.certificate.unwrap();
        assert_eq!((files.cert.to_str(), files.key.to_str()), (Some("/certs/chain.pem"), Some("/certs/key.pem")));
        assert_eq!(settings.renew, Duration::from_secs(60));
        let own: [IpAddr; 2] = ["203.0.113.7", "2001:db8::7"].map(|ip| ip.parse().unwrap());
        assert_eq!(settings.config.own_addresses, own);
        assert!(!settings.find_own_ipv4 && !settings.watch_own_ipv6);
        assert!(!settings.config.listen);
        assert_eq!(settings.config.dns, Some(Dns::Https("https://dns.example/dns-query".into())));
        assert_eq!(settings.config.max_sockets_per_session, 12);
        assert_eq!(settings.config.max_held_upload_bytes, 4 << 30);
        assert_eq!((settings.policy.max_sessions, settings.policy.max_sockets), (3, 30));
        assert!(settings.policy.allow_private_targets);
        assert_eq!(settings.policy.min_bind_port, 2000);
        assert_eq!(settings.credentials, ["first", "second"]);
        assert_eq!(settings.drain, Duration::from_secs(20));
    }

    #[test]
    fn a_value_that_does_not_parse_is_refused_by_its_name_and_never_repeated() {
        for (name, value) in [
            ("WEBVPN_ADDRESS", "relay.example"),
            ("WEBVPN_WEBTRANSPORT_PORT", "65536"),
            ("WEBVPN_WEBSOCKET_PORT", "-1"),
            ("WEBVPN_HTTP_ADDRESS", "300.0.0.1"),
            ("WEBVPN_HTTP_PORT", "eighty"),
            ("WEBVPN_OWN_ADDRESSES", "203.0.113.7,203.0.113.300"),
            ("WEBVPN_OWN_ADDRESSES", "203.0.113.7,"),
            ("WEBVPN_WATCH_OWN_IPV6", "yes"),
            ("WEBVPN_LISTEN", "1"),
            ("WEBVPN_DNS_UPSTREAM", "192.0.2.53"),
            ("WEBVPN_DNS_UPSTREAM", "resolver.example/dns-query"),
            ("WEBVPN_MAX_SOCKETS_PER_SESSION", "many"),
            ("WEBVPN_MAX_HELD_UPLOAD_BYTES", "1GiB"),
            ("WEBVPN_MAX_SESSIONS", "1.5"),
            ("WEBVPN_MAX_SOCKETS", ""),
            ("WEBVPN_ALLOW_PRIVATE_TARGETS", "TRUE"),
            ("WEBVPN_MIN_BIND_PORT", "70000"),
            ("WEBVPN_CREDENTIALS", "secret-one,,secret-two"),
            ("WEBVPN_DRAIN_SECONDS", "5s"),
        ] {
            let refusal = refusal(&[(name, value)]);
            assert!(refusal.starts_with(name), "{refusal:?} does not name {name}");
            for item in value.split(',').filter(|item| item.len() > 2) {
                assert!(!refusal.contains(item), "{refusal:?} repeats the value of {name}");
            }
        }
    }

    #[test]
    fn a_value_that_is_not_text_is_refused_by_its_name() {
        let refusal = Settings::parse(|name| match name {
            "WEBVPN_CREDENTIALS" => Err(VarError::NotUnicode(OsString::from("x"))),
            _ => Err(VarError::NotPresent),
        });
        assert_eq!(refusal.err().unwrap().to_string(), "WEBVPN_CREDENTIALS is not valid text");
    }

    #[test]
    fn a_budget_of_0_for_held_upload_is_refused_by_its_name() {
        let refusal = refusal(&[("WEBVPN_MAX_HELD_UPLOAD_BYTES", "0")]);
        assert!(refusal.starts_with("WEBVPN_MAX_HELD_UPLOAD_BYTES is 0"), "{refusal}");
        assert_eq!(parse(&[("WEBVPN_MAX_HELD_UPLOAD_BYTES", "1")]).unwrap().config.max_held_upload_bytes, 1);
    }

    #[test]
    fn a_certificate_without_its_key_or_a_key_without_its_certificate_is_refused() {
        for name in ["WEBVPN_CERT", "WEBVPN_KEY"] {
            let refusal = refusal(&[(name, "/certs/one.pem")]);
            assert!(refusal.contains("WEBVPN_CERT and WEBVPN_KEY go together"), "{refusal}");
        }
    }

    #[test]
    fn an_unset_empty_or_blank_dns_variable_looks_up_no_name_and_a_web_address_is_an_endpoint() {
        assert_eq!(parse(&[]).unwrap().config.dns, None);
        for blank in ["", " ", "\t\n"] {
            assert_eq!(parse(&[("WEBVPN_DNS_UPSTREAM", blank)]).unwrap().config.dns, None, "{blank:?}");
        }
        for value in ["https://dns.example/dns-query", "http://192.0.2.53/dns-query", " HTTPS://dns.example/"] {
            assert_eq!(parse(&[("WEBVPN_DNS_UPSTREAM", value)]).unwrap().config.dns, Some(Dns::Https(value.into())));
        }
        // the daemon asks neither the host's resolver nor a DNS server
        for value in ["192.0.2.53", "192.0.2.53:53", "[2001:db8::53]:53", "system", "ftp://dns.example"] {
            assert!(refusal(&[("WEBVPN_DNS_UPSTREAM", value)]).starts_with("WEBVPN_DNS_UPSTREAM is no web address"));
        }
    }

    #[test]
    fn where_clients_may_reach_private_addresses_no_address_is_the_relay_s_own_unless_named() {
        let private = ("WEBVPN_ALLOW_PRIVATE_TARGETS", "true");
        let settings = parse(&[private]).unwrap();
        assert!(!settings.find_own_ipv4 && !settings.watch_own_ipv6);
        assert!(parse(&[private, ("WEBVPN_WATCH_OWN_IPV6", "true")]).unwrap().watch_own_ipv6);
    }

    #[test]
    fn an_empty_list_is_no_item() {
        let settings = parse(&[("WEBVPN_CREDENTIALS", ""), ("WEBVPN_OWN_ADDRESSES", " ")]).unwrap();
        assert!(settings.credentials.is_empty());
        assert!(settings.config.own_addresses.is_empty() && !settings.find_own_ipv4, "none, and none to be found");
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn ip_tunnels_take_a_device_and_its_network() {
        let settings = parse(&[
            ("WEBVPN_IP_DEVICE", "webvpn0"),
            ("WEBVPN_IP_POOL", "198.18.0.0/16"),
            ("WEBVPN_MAX_TUNNEL_PACKETS_PER_SECOND", "500"),
            ("WEBVPN_MAX_TUNNELS_PER_SESSION", "4"),
        ])
        .unwrap();
        let tunnel = settings.ip_tunnel.unwrap();
        assert_eq!(tunnel.device, "webvpn0");
        assert_eq!((tunnel.pool.network(), tunnel.pool.prefix()), (Ipv4Addr::new(198, 18, 0, 0), 16));
        assert_eq!(settings.config.max_tunnel_packets_per_second, Some(500));
        assert_eq!(settings.config.max_tunnels_per_session, 4);

        let lifted = parse(&[("WEBVPN_MAX_TUNNEL_PACKETS_PER_SECOND", "0")]).unwrap();
        assert_eq!(lifted.config.max_tunnel_packets_per_second, None, "0 lifts the ceiling");
        assert_eq!(tunnel.ports, None, "no public ports by default");
        // unlike the packets a second, 0 tunnels would refuse every one
        let said = refusal(&[("WEBVPN_MAX_TUNNELS_PER_SESSION", "0")]);
        assert_eq!(said, "WEBVPN_MAX_TUNNELS_PER_SESSION is 0: a relay without tunnels leaves WEBVPN_IP_DEVICE unset");
    }

    #[cfg(target_os = "linux")]
    const TUNNELS: [(&str, &str); 3] =
        [("WEBVPN_IP_DEVICE", "webvpn0"), ("WEBVPN_IP_POOL", "198.18.0.0/16"), ("WEBVPN_OWN_ADDRESSES", "203.0.113.7")];

    #[cfg(target_os = "linux")]
    #[test]
    fn public_ports_take_a_range_and_a_block_size() {
        let with = |more: &[(&'static str, &'static str)]| parse(&[&TUNNELS[..], more].concat());
        let ports = with(&[("WEBVPN_IP_PORTS", "30000-30999")]).unwrap().ip_tunnel.unwrap().ports;
        assert_eq!(ports, Some(PortBlocks { first: 30000, last: 30999, per_tunnel: 8 }));
        let more = [("WEBVPN_IP_PORTS", "30000-30999"), ("WEBVPN_IP_PORTS_PER_TUNNEL", "1000")];
        let ports = with(&more).unwrap().ip_tunnel.unwrap().ports;
        assert_eq!(ports, Some(PortBlocks { first: 30000, last: 30999, per_tunnel: 1000 }));
        for refused in ["30000", "30000-", "0-10", "20-10", "1-65536", "a-b", " 1-2"] {
            let said = refusal(&[&TUNNELS[..], &[("WEBVPN_IP_PORTS", refused)]].concat());
            assert!(said.starts_with("WEBVPN_IP_PORTS does not parse"), "{refused}: {said}");
        }
        for size in ["0", "1001"] {
            let said = refusal(&[&more[..1], &TUNNELS[..], &[("WEBVPN_IP_PORTS_PER_TUNNEL", size)]].concat());
            assert!(said.starts_with("WEBVPN_IP_PORTS_PER_TUNNEL is 0 or more"), "{size}: {said}");
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn public_ports_need_a_device_and_an_own_ipv4_address() {
        let said = refusal(&[("WEBVPN_IP_PORTS", "30000-30999"), ("WEBVPN_OWN_ADDRESSES", "203.0.113.7")]);
        assert_eq!(said, "WEBVPN_IP_PORTS is set without WEBVPN_IP_DEVICE");
        let ipv6 =
            [TUNNELS[0], TUNNELS[1], ("WEBVPN_OWN_ADDRESSES", "2001:db8::7"), ("WEBVPN_IP_PORTS", "30000-30999")];
        assert!(refusal(&ipv6).starts_with("WEBVPN_IP_PORTS needs the relay's public IPv4 address"));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn public_ports_stay_clear_of_the_relays_own_ports() {
        for (range, name) in [
            ("4000-4999", "WEBVPN_WEBTRANSPORT_PORT"),
            ("8440-8450", "WEBVPN_WEBSOCKET_PORT"),
            ("8080-8087", "WEBVPN_HTTP_PORT"),
            ("1000-1999", "WEBVPN_MIN_BIND_PORT"),
            ("61000-65535", "49152"),
            ("40000-49152", "49152"),
        ] {
            let said = refusal(&[&TUNNELS[..], &[("WEBVPN_IP_PORTS", range)]].concat());
            assert!(said.starts_with("WEBVPN_IP_PORTS") && said.contains(name), "{range}: {said}");
        }
        for range in ["1024-1999", "40000-49151"] {
            assert!(parse(&[&TUNNELS[..], &[("WEBVPN_IP_PORTS", range)]].concat()).is_ok(), "{range}");
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn the_public_ports_of_the_host_s_other_relays_take_ranges_clear_of_the_relay_s_own_and_under_49152() {
        let settings = parse(&[("WEBVPN_IP_OTHER_PORTS", "31000-31039, 32000-32999")]).unwrap();
        assert_eq!(settings.config.other_public_ports, [31000..=31039, 32000..=32999]);
        assert!(parse(&[]).unwrap().config.other_public_ports.is_empty());
        assert!(parse(&[("WEBVPN_IP_OTHER_PORTS", " ")]).unwrap().config.other_public_ports.is_empty());
        let own = [&TUNNELS[..], &[("WEBVPN_IP_PORTS", "30000-30999")]].concat();
        let beside = parse(&[&own[..], &[("WEBVPN_IP_OTHER_PORTS", "31000-31999,29000-29999")]].concat()).unwrap();
        assert_eq!(beside.config.other_public_ports, [31000..=31999, 29000..=29999]);

        let refused = |value: &'static str, more: &[(&'static str, &'static str)]| {
            let said = refusal(&[more, &[("WEBVPN_IP_OTHER_PORTS", value)]].concat());
            assert!(!said.contains(value), "{said:?} repeats the value");
            said
        };
        for malformed in ["31000", "31000-", "0-10", "20-10", "1-65536", "a-b", "31000-31039,", "1-2,,3-4", "1-2;3-4"] {
            let said = refused(malformed, &[]);
            assert!(said.starts_with("WEBVPN_IP_OTHER_PORTS does not parse"), "{malformed}: {said}");
        }
        for overlapping in ["30999-31999", "29000-30000", "30500-30501", "1024-2000,29999-31000"] {
            let said = refused(overlapping, &own);
            assert!(said.starts_with("WEBVPN_IP_OTHER_PORTS overlaps WEBVPN_IP_PORTS"), "{overlapping}: {said}");
        }
        for reaching in ["40000-49152", "1024-2000,60000-60001"] {
            let said = refused(reaching, &[]);
            assert!(said.starts_with("WEBVPN_IP_OTHER_PORTS reaches 49152"), "{reaching}: {said}");
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn the_public_ports_of_the_host_s_other_relays_stay_clear_of_the_relay_s_own_ports_and_the_lowest_bind_port() {
        let lowest = [("WEBVPN_MIN_BIND_PORT", "2000")];
        let http = [("WEBVPN_HTTP_PORT", "9000")];
        let own = [&TUNNELS[..], &[("WEBVPN_IP_PORTS", "30000-30999")]].concat();
        for (value, name, more) in [
            ("4000-4999", "WEBVPN_WEBTRANSPORT_PORT", &[][..]),
            ("31000-31039,8440-8450", "WEBVPN_WEBSOCKET_PORT", &[]),
            ("8080-8087", "WEBVPN_HTTP_PORT", &[]),
            ("8070-8090", "WEBVPN_HTTP_PORT", &own),
            ("9000-9000", "WEBVPN_HTTP_PORT", &http),
            ("1000-1999", "WEBVPN_MIN_BIND_PORT", &[]),
            ("31000-31039,1500-1600", "WEBVPN_MIN_BIND_PORT", &lowest),
        ] {
            let said = refusal(&[more, &[("WEBVPN_IP_OTHER_PORTS", value)]].concat());
            assert!(said.starts_with("WEBVPN_IP_OTHER_PORTS") && said.contains(name), "{value}: {said}");
            assert!(!said.contains(value), "{said:?} repeats the value");
        }
        for (value, more) in [("1024-1099", &[][..]), ("2000-2099", &lowest), ("8080-8080", &http)] {
            let settings = parse(&[more, &[("WEBVPN_IP_OTHER_PORTS", value)]].concat());
            assert!(settings.is_ok(), "{value} with {more:?}");
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn two_relays_of_one_host_each_given_the_other_s_public_ports_start() {
        for (pool, ports, other, carrier, http) in [
            ("198.18.0.0/28", "20000-20103", "21000-21103", "443", "8080"),
            ("198.18.0.16/28", "21000-21103", "20000-20103", "444", "8081"),
        ] {
            let started = parse(&[
                ("WEBVPN_IP_DEVICE", "webvpn0"),
                ("WEBVPN_IP_POOL", pool),
                ("WEBVPN_OWN_ADDRESSES", "203.0.113.7"),
                ("WEBVPN_IP_PORTS", ports),
                ("WEBVPN_IP_OTHER_PORTS", other),
                ("WEBVPN_WEBTRANSPORT_PORT", carrier),
                ("WEBVPN_WEBSOCKET_PORT", carrier),
                ("WEBVPN_HTTP_PORT", http),
            ]);
            assert!(started.is_ok(), "{pool}: {:?}", started.err());
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn a_device_without_its_network_or_a_network_without_its_device_is_refused() {
        let alone = refusal(&[("WEBVPN_IP_DEVICE", "webvpn0")]);
        assert!(alone.starts_with("WEBVPN_IP_DEVICE is set without WEBVPN_IP_POOL"), "{alone}");
        let alone = refusal(&[("WEBVPN_IP_POOL", "198.18.0.0/16")]);
        assert!(alone.starts_with("WEBVPN_IP_POOL is set without WEBVPN_IP_DEVICE"), "{alone}");
        for (name, value) in [
            ("WEBVPN_IP_POOL", "198.51.0.0/33"),
            ("WEBVPN_MAX_TUNNEL_PACKETS_PER_SECOND", "-4"),
            ("WEBVPN_MAX_TUNNELS_PER_SESSION", "many"),
        ] {
            let said = refusal(&[("WEBVPN_IP_DEVICE", "webvpn0"), ("WEBVPN_IP_POOL", "198.18.0.0/16"), (name, value)]);
            assert!(said.starts_with(&format!("{name} does not parse")), "{said}");
            assert!(!said.contains(value), "{said:?} repeats the value of {name}");
        }
    }

    #[cfg(not(target_os = "linux"))]
    #[test]
    fn ip_tunnels_are_refused_off_linux() {
        for name in IP_TUNNEL_VARIABLES {
            let refusal = refusal(&[(name, "1")]);
            assert_eq!(refusal, format!("{name} is set, but IP tunnels need Linux"));
        }
    }
}
