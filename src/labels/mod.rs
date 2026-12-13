//! Destination labels without network access (§6.4, P1, P2).

pub mod asn;
pub mod dns;

use std::net::IpAddr;

pub use asn::AsnTable;
pub use dns::DnsCache;

/// Organisation and hostname for a remote address.
pub trait Labeler {
    fn org(&self, ip: IpAddr) -> Option<&str>;
}

impl Labeler for AsnTable {
    fn org(&self, ip: IpAddr) -> Option<&str> {
        self.lookup(ip)
    }
}

/// A labeler that knows nothing, for tests and when no table is installed.
pub struct NoLabels;

impl Labeler for NoLabels {
    fn org(&self, _ip: IpAddr) -> Option<&str> {
        None
    }
}
