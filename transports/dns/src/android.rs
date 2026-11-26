//! DNS lookups through Android's system resolver, available from Android 10 (API level 29).
//!
//! The system resolver follows network changes, Private DNS and VPNs by itself.

use hickory_resolver::{
    net::NoRecords,
    proto::{
        op::{Message, Query, ResponseCode},
        rr::Record,
    },
};

#[cfg(target_os = "android")]
pub(crate) use self::system::AndroidResolver;
use crate::{Lookup, ResolveError};

/// Turns the raw response to `query` into a [`Lookup`] of the queried record type.
fn to_lookup(query: Query, response: &[u8]) -> Result<Lookup, ResolveError> {
    let message = Message::from_vec(response)?;
    let response_code = message.metadata.response_code;
    if response_code != ResponseCode::NoError && response_code != ResponseCode::NXDomain {
        return Err(ResolveError::Msg(format!(
            "DNS query for {} failed: {response_code}",
            query.name()
        )));
    }
    let records: Vec<Record> = message
        .answers
        .into_iter()
        .filter(|record| record.record_type() == query.query_type())
        .collect();
    if records.is_empty() {
        return Err(NoRecords::new(query, response_code).into());
    }
    Ok(Lookup::new_with_max_ttl(query, records))
}

#[cfg(target_os = "android")]
mod system {
    use std::{
        ffi::{CString, c_char, c_int, c_void},
        io,
        mem::ManuallyDrop,
        os::fd::{AsRawFd, RawFd},
        sync::OnceLock,
    };

    use ::tokio::io::{Interest, unix::AsyncFd};
    use hickory_resolver::proto::{
        op::Query,
        rr::{Name, RecordType},
    };

    use super::to_lookup;
    use crate::{Lookup, LookupIp, ResolveError, Resolver};

    /// `NETWORK_UNSPECIFIED` from `<android/multinetwork.h>`: the default network.
    const NETWORK_UNSPECIFIED: u64 = 0;
    const CLASS_IN: c_int = 1;
    const MAX_RESPONSE_LEN: usize = u16::MAX as usize;

    type NQuery = unsafe extern "C" fn(u64, *const c_char, c_int, c_int, u32) -> c_int;
    type NResult = unsafe extern "C" fn(c_int, *mut c_int, *mut u8, usize) -> c_int;
    type Cancel = unsafe extern "C" fn(c_int);

    /// The resolver functions of `libandroid.so`.
    ///
    /// Loaded at runtime, because they are missing below API level 29.
    struct Api {
        query: NQuery,
        result: NResult,
        cancel: Cancel,
    }

    fn api() -> Option<&'static Api> {
        static API: OnceLock<Option<Api>> = OnceLock::new();
        API.get_or_init(|| {
            let api = load();
            if api.is_none() {
                tracing::warn!("android_res_nquery is unavailable, DNS lookups require Android 10");
            }
            api
        })
        .as_ref()
    }

    fn load() -> Option<Api> {
        // SAFETY: The library stays loaded for the lifetime of the process,
        // and each symbol is transmuted to its signature in `<android/multinetwork.h>`.
        unsafe {
            let library = libc::dlopen(c"libandroid.so".as_ptr(), libc::RTLD_NOW);
            if library.is_null() {
                return None;
            }
            let symbol = |name: &std::ffi::CStr| -> Option<*mut c_void> {
                let symbol = libc::dlsym(library, name.as_ptr());
                (!symbol.is_null()).then_some(symbol)
            };
            Some(Api {
                query: std::mem::transmute::<*mut c_void, NQuery>(symbol(c"android_res_nquery")?),
                result: std::mem::transmute::<*mut c_void, NResult>(symbol(
                    c"android_res_nresult",
                )?),
                cancel: std::mem::transmute::<*mut c_void, Cancel>(symbol(c"android_res_cancel")?),
            })
        }
    }

    /// A query in flight. Dropping it cancels the query.
    struct Pending {
        fd: RawFd,
        api: &'static Api,
    }

    impl AsRawFd for Pending {
        fn as_raw_fd(&self) -> RawFd {
            self.fd
        }
    }

    impl Pending {
        /// Reads the response into `buffer` and returns its length.
        fn finish(self, buffer: &mut [u8]) -> io::Result<usize> {
            let this = ManuallyDrop::new(self);
            let mut rcode = 0;
            // SAFETY: `android_res_nresult` closes the descriptor, which is
            // why `this` is not dropped.
            let len = unsafe {
                (this.api.result)(this.fd, &mut rcode, buffer.as_mut_ptr(), buffer.len())
            };
            usize::try_from(len).map_err(|_| io::Error::from_raw_os_error(-len))
        }
    }

    impl Drop for Pending {
        fn drop(&mut self) {
            // SAFETY: Cancels the query and closes its descriptor, which is not used afterwards.
            unsafe { (self.api.cancel)(self.fd) }
        }
    }

    /// Resolves names through the system resolver of the device's default network.
    ///
    /// Must be used within a Tokio runtime.
    #[derive(Clone, Debug, Default)]
    pub(crate) struct AndroidResolver;

    impl AndroidResolver {
        async fn query(name: &str, record_type: RecordType) -> Result<Lookup, ResolveError> {
            let api = api().ok_or(ResolveError::Message(
                "DNS lookups require Android 10 or later",
            ))?;
            let query = Query::query(Name::from_utf8(name)?, record_type);
            let dname = CString::new(name).map_err(|e| ResolveError::Msg(e.to_string()))?;
            // SAFETY: `dname` is a valid C string that outlives the call.
            let fd = unsafe {
                (api.query)(
                    NETWORK_UNSPECIFIED,
                    dname.as_ptr(),
                    CLASS_IN,
                    c_int::from(u16::from(record_type)),
                    0,
                )
            };
            if fd < 0 {
                return Err(io::Error::from_raw_os_error(-fd).into());
            }
            let pending = AsyncFd::with_interest(Pending { fd, api }, Interest::READABLE)?;
            drop(pending.readable().await?);
            let mut response = vec![0; MAX_RESPONSE_LEN];
            let len = pending.into_inner().finish(&mut response)?;
            to_lookup(query, &response[..len])
        }
    }

    impl Resolver for AndroidResolver {
        async fn lookup_ip(&self, name: String) -> Result<LookupIp, ResolveError> {
            let (v4, v6) = futures::join!(
                Self::query(&name, RecordType::A),
                Self::query(&name, RecordType::AAAA)
            );
            let (query, records) = match (v4, v6) {
                (Err(error), Err(_)) => return Err(error),
                (Ok(v4), v6) => {
                    let mut records = v4.answers().to_vec();
                    records.extend(v6.iter().flat_map(|v6| v6.answers().iter().cloned()));
                    (v4.query().clone(), records)
                }
                (Err(_), Ok(v6)) => (v6.query().clone(), v6.answers().to_vec()),
            };
            Ok(Lookup::new_with_max_ttl(query, records).into())
        }

        async fn ipv4_lookup(&self, name: String) -> Result<Lookup, ResolveError> {
            Self::query(&name, RecordType::A).await
        }

        async fn ipv6_lookup(&self, name: String) -> Result<Lookup, ResolveError> {
            Self::query(&name, RecordType::AAAA).await
        }

        async fn txt_lookup(&self, name: String) -> Result<Lookup, ResolveError> {
            Self::query(&name, RecordType::TXT).await
        }
    }
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use hickory_resolver::proto::{
        op::{Message, MessageType, OpCode, Query, ResponseCode},
        rr::{Name, RData, Record, RecordType, rdata::TXT},
    };

    use super::*;

    fn query(record_type: RecordType) -> Query {
        Query::query(Name::from_ascii("example.com.").unwrap(), record_type)
    }

    fn response(response_code: ResponseCode, answers: Vec<RData>) -> Vec<u8> {
        let mut message = Message::new(1, MessageType::Response, OpCode::Query);
        message.metadata.response_code = response_code;
        message.add_query(query(RecordType::A));
        message.add_answers(
            answers
                .into_iter()
                .map(|rdata| Record::from_rdata(query(RecordType::A).name().clone(), 60, rdata)),
        );
        message.to_vec().unwrap()
    }

    fn a(last: u8) -> RData {
        RData::A(Ipv4Addr::new(192, 0, 2, last).into())
    }

    #[test]
    fn keeps_only_records_of_the_queried_type() {
        let txt = RData::TXT(TXT::new(vec!["dnsaddr=/ip4/192.0.2.1".into()]));
        let response = response(ResponseCode::NoError, vec![a(1), txt, a(2)]);

        let lookup = to_lookup(query(RecordType::A), &response).unwrap();

        let answers: Vec<_> = lookup.answers().iter().map(|r| r.data.clone()).collect();
        assert_eq!(answers, vec![a(1), a(2)]);
    }

    #[test]
    fn nxdomain_is_reported_as_no_records() {
        let response = response(ResponseCode::NXDomain, vec![]);

        let error = to_lookup(query(RecordType::A), &response).unwrap_err();

        assert!(error.is_no_records_found(), "{error:?}");
    }

    #[test]
    fn answer_without_matching_records_is_reported_as_no_records() {
        let response = response(ResponseCode::NoError, vec![a(1)]);

        let error = to_lookup(query(RecordType::AAAA), &response).unwrap_err();

        assert!(error.is_no_records_found(), "{error:?}");
    }

    #[test]
    fn server_failure_is_an_error() {
        let response = response(ResponseCode::ServFail, vec![a(1)]);

        let error = to_lookup(query(RecordType::A), &response).unwrap_err();

        assert!(!error.is_no_records_found(), "{error:?}");
    }

    #[test]
    fn malformed_response_is_an_error() {
        assert!(to_lookup(query(RecordType::A), &[0, 1, 2]).is_err());
    }
}
