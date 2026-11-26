//! Reads the DNS servers the system currently uses, through libresolv.
//!
//! Unlike [`hickory_resolver::system_conf`], which reads the System Configuration
//! dynamic store, this also works on iOS.

use std::{
    ffi::c_int,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    ptr,
};

use hickory_resolver::config::{NameServerConfig, ResolverConfig, ResolverOpts};

use crate::ResolveError;

/// Storage for `struct __res_state` from `<resolv.h>`, which takes about 580 bytes.
#[repr(C, align(8))]
struct ResState([u8; 2048]);

/// `union res_9_sockaddr_union` from `<resolv.h>`.
#[repr(C, align(8))]
#[derive(Clone, Copy)]
struct SockaddrUnion([u8; 128]);

const MAX_SERVERS: usize = 8;

#[link(name = "resolv")]
unsafe extern "C" {
    fn res_9_ninit(state: *mut ResState) -> c_int;
    fn res_9_getservers(state: *mut ResState, servers: *mut SockaddrUnion, count: c_int) -> c_int;
    fn res_9_ndestroy(state: *mut ResState);
}

pub(crate) fn read_system_conf() -> Result<(ResolverConfig, ResolverOpts), ResolveError> {
    let mut state = ResState([0; 2048]);
    let mut servers = [SockaddrUnion([0; 128]); MAX_SERVERS];
    // SAFETY: `state` is zeroed and larger than `struct __res_state`, `servers`
    // holds `MAX_SERVERS` entries, and `state` is destroyed after a successful init.
    let count = unsafe {
        if res_9_ninit(&mut state) != 0 {
            return Err(ResolveError::Message("res_ninit failed"));
        }
        let count = res_9_getservers(&mut state, servers.as_mut_ptr(), MAX_SERVERS as c_int);
        res_9_ndestroy(&mut state);
        count
    };
    let count = usize::try_from(count).unwrap_or(0).min(MAX_SERVERS);
    let name_servers: Vec<NameServerConfig> = servers[..count]
        .iter()
        .filter_map(SockaddrUnion::ip)
        .map(NameServerConfig::udp_and_tcp)
        .collect();
    if name_servers.is_empty() {
        return Err(ResolveError::Message("no DNS servers configured"));
    }
    Ok((
        ResolverConfig::from_parts(None, Vec::new(), name_servers),
        ResolverOpts::default(),
    ))
}

impl SockaddrUnion {
    fn ip(&self) -> Option<IpAddr> {
        // Apple's `sockaddr` starts with a length byte, followed by the family byte.
        match c_int::from(self.0[1]) {
            libc::AF_INET => {
                // SAFETY: The union holds a `sockaddr_in`, and both are 128 bytes or less.
                let sin: libc::sockaddr_in = unsafe { ptr::read_unaligned(self.0.as_ptr().cast()) };
                Some(Ipv4Addr::from(u32::from_be(sin.sin_addr.s_addr)).into())
            }
            libc::AF_INET6 => {
                // SAFETY: The union holds a `sockaddr_in6`, and both are 128 bytes or less.
                let sin6: libc::sockaddr_in6 =
                    unsafe { ptr::read_unaligned(self.0.as_ptr().cast()) };
                Some(Ipv6Addr::from(sin6.sin6_addr.s6_addr).into())
            }
            _ => None,
        }
    }
}
