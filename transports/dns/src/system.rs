#[cfg(not(target_os = "android"))]
use hickory_resolver::{
    TokioResolver,
    config::{ResolverConfig, ResolverOpts},
    net::runtime::TokioRuntimeProvider,
};

#[cfg(target_os = "android")]
use crate::android::AndroidResolver;
#[cfg(not(target_os = "android"))]
use crate::reloading::Reloading;
use crate::{Lookup, LookupIp, ResolveError, Resolver};

/// A [`Resolver`] that follows the operating system's DNS configuration as it changes,
/// e.g. when the device switches networks.
///
/// - On Android, every lookup goes through the system resolver, which requires
///   Android 10 (API level 29). Lookups fail on older versions.
/// - On Apple platforms, the DNS servers are read through libresolv on every lookup.
/// - Elsewhere, the configuration is read on every lookup, from `/etc/resolv.conf` on
///   Unix and from the network adapters on Windows.
///
/// Outside Android, the inner resolver is rebuilt when the configuration changes, and
/// a failed lookup is retried once if the configuration changed during it. Without
/// a configuration, lookups fail until one appears.
///
/// Lookups must run within a Tokio runtime.
#[derive(Clone)]
pub struct SystemResolver(Inner);

#[cfg(target_os = "android")]
type Inner = AndroidResolver;
#[cfg(not(target_os = "android"))]
type Inner = Reloading<SystemConfig, TokioResolver>;

impl SystemResolver {
    /// Creates a resolver that reads the system configuration when it is first used.
    pub fn new() -> Self {
        #[cfg(target_os = "android")]
        let inner = AndroidResolver;
        #[cfg(not(target_os = "android"))]
        let inner = Reloading::new(SystemConfig::read, SystemConfig::build);
        Self(inner)
    }
}

impl Default for SystemResolver {
    fn default() -> Self {
        Self::new()
    }
}

impl std::fmt::Debug for SystemResolver {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SystemResolver").finish_non_exhaustive()
    }
}

impl Resolver for SystemResolver {
    async fn lookup_ip(&self, name: String) -> Result<LookupIp, ResolveError> {
        self.0.lookup_ip(name).await
    }

    async fn ipv4_lookup(&self, name: String) -> Result<Lookup, ResolveError> {
        self.0.ipv4_lookup(name).await
    }

    async fn ipv6_lookup(&self, name: String) -> Result<Lookup, ResolveError> {
        self.0.ipv6_lookup(name).await
    }

    async fn txt_lookup(&self, name: String) -> Result<Lookup, ResolveError> {
        self.0.txt_lookup(name).await
    }
}

#[cfg(not(target_os = "android"))]
#[derive(Clone)]
struct SystemConfig {
    config: ResolverConfig,
    opts: ResolverOpts,
    /// hickory's configuration types don't implement `PartialEq`.
    fingerprint: String,
}

#[cfg(not(target_os = "android"))]
impl PartialEq for SystemConfig {
    fn eq(&self, other: &Self) -> bool {
        self.fingerprint == other.fingerprint
    }
}

#[cfg(not(target_os = "android"))]
impl SystemConfig {
    fn read() -> Result<Self, ResolveError> {
        #[cfg(target_vendor = "apple")]
        let (config, opts) = crate::apple::read_system_conf()?;
        #[cfg(not(target_vendor = "apple"))]
        let (config, opts) = hickory_resolver::system_conf::read_system_conf()?;
        let fingerprint = format!("{config:?} {opts:?}");
        Ok(Self {
            config,
            opts,
            fingerprint,
        })
    }

    fn build(&self) -> Result<TokioResolver, ResolveError> {
        TokioResolver::builder_with_config(self.config.clone(), TokioRuntimeProvider::default())
            .with_options(self.opts.clone())
            .build()
    }
}
