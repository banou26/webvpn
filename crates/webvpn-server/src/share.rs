//! What one visitor may take of something all visitors share.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv6Addr};
use std::sync::{Arc, Mutex, Weak};

use tokio::sync::Semaphore;

/// The permits each visitor has, for something the relay has few of.
pub(crate) struct Shares {
    each: usize,
    visitors: Mutex<HashMap<IpAddr, Weak<Semaphore>>>,
}

impl Shares {
    pub fn new(each: usize) -> Self {
        Self { each, visitors: Mutex::default() }
    }

    /// The permits of the visitor at `ip`, shared by all that ask for them and kept only while one of those holds them.
    pub fn of(&self, ip: IpAddr) -> Arc<Semaphore> {
        let mut visitors = self.visitors.lock().unwrap();
        visitors.retain(|_, permits| permits.strong_count() > 0);
        let visitor = visitor(ip);
        if let Some(permits) = visitors.get(&visitor).and_then(Weak::upgrade) {
            return permits;
        }
        let permits = Arc::new(Semaphore::new(self.each));
        visitors.insert(visitor, Arc::downgrade(&permits));
        permits
    }
}

// IPv4 as it is, IPv6 as its /64: a client may take any address in its /64, so all of them are one visitor
fn visitor(ip: IpAddr) -> IpAddr {
    match ip.to_canonical() {
        IpAddr::V4(v4) => IpAddr::V4(v4),
        IpAddr::V6(v6) => {
            let s = v6.segments();
            IpAddr::V6(Ipv6Addr::new(s[0], s[1], s[2], s[3], 0, 0, 0, 0))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_visitor_is_all_that_come_from_one_address_and_is_kept_only_while_one_holds_its_permits() {
        let shares = Shares::new(1);
        let first = shares.of(IpAddr::from([198, 51, 100, 60]));
        assert!(Arc::ptr_eq(&first, &shares.of(IpAddr::from([198, 51, 100, 60]))));
        assert!(Arc::ptr_eq(&first, &shares.of("::ffff:198.51.100.60".parse().unwrap())));
        assert!(!Arc::ptr_eq(&first, &shares.of(IpAddr::from([198, 51, 100, 61]))));
        let v6 = shares.of("2001:db8:1:2::7".parse().unwrap());
        assert!(Arc::ptr_eq(&v6, &shares.of("2001:db8:1:2:ffff::9".parse().unwrap())));
        assert!(!Arc::ptr_eq(&v6, &shares.of("2001:db8:1:3::7".parse().unwrap())));

        drop((first, v6));
        let _next = shares.of(IpAddr::from([198, 51, 100, 62]));
        let visitors = shares.visitors.lock().unwrap();
        assert_eq!(visitors.keys().collect::<Vec<_>>(), [&IpAddr::from([198, 51, 100, 62])]);
    }
}
