use std::{future::Future, sync::Arc};

use parking_lot::Mutex;

use crate::{Lookup, LookupIp, ResolveError, Resolver};

type Load<C> = dyn Fn() -> Result<C, ResolveError> + Send + Sync;
type Build<C, R> = dyn Fn(&C) -> Result<R, ResolveError> + Send + Sync;

/// A [`Resolver`] that reads its configuration on every lookup.
///
/// The inner resolver is rebuilt whenever the configuration differs from the one
/// it was built from. After a failed lookup the inner resolver is discarded, and
/// the lookup is retried once if the configuration has changed in the meantime.
/// Without a configuration, lookups fail until one appears.
pub(crate) struct Reloading<C, R> {
    load: Arc<Load<C>>,
    build: Arc<Build<C, R>>,
    current: Arc<Mutex<Option<(C, R)>>>,
}

impl<C, R> Clone for Reloading<C, R> {
    fn clone(&self) -> Self {
        Self {
            load: self.load.clone(),
            build: self.build.clone(),
            current: self.current.clone(),
        }
    }
}

impl<C, R> Reloading<C, R>
where
    C: PartialEq + Clone,
    R: Clone,
{
    pub(crate) fn new(
        load: impl Fn() -> Result<C, ResolveError> + Send + Sync + 'static,
        build: impl Fn(&C) -> Result<R, ResolveError> + Send + Sync + 'static,
    ) -> Self {
        Self {
            load: Arc::new(load),
            build: Arc::new(build),
            current: Arc::new(Mutex::new(None)),
        }
    }

    fn resolver_for(&self, config: &C) -> Result<R, ResolveError> {
        let mut current = self.current.lock();
        match current.as_ref() {
            Some((built_from, resolver)) if built_from == config => Ok(resolver.clone()),
            _ => {
                let resolver = (self.build)(config)?;
                *current = Some((config.clone(), resolver.clone()));
                Ok(resolver)
            }
        }
    }

    fn discard(&self, config: &C) {
        let mut current = self.current.lock();
        if current
            .as_ref()
            .is_some_and(|(built_from, _)| built_from == config)
        {
            *current = None;
        }
    }

    async fn lookup<T, F, Fut>(&self, lookup: F) -> Result<T, ResolveError>
    where
        F: Fn(R) -> Fut,
        Fut: Future<Output = Result<T, ResolveError>>,
    {
        let config = (self.load)()?;
        let error = match lookup(self.resolver_for(&config)?).await {
            Ok(found) => return Ok(found),
            Err(error) => error,
        };
        self.discard(&config);
        match (self.load)() {
            Ok(fresh) if fresh != config => lookup(self.resolver_for(&fresh)?).await,
            _ => Err(error),
        }
    }
}

impl<C, R> Resolver for Reloading<C, R>
where
    C: PartialEq + Clone + Send + Sync,
    R: Resolver + Clone + Send + Sync,
{
    async fn lookup_ip(&self, name: String) -> Result<LookupIp, ResolveError> {
        self.lookup(|r| {
            let name = name.clone();
            async move { r.lookup_ip(name).await }
        })
        .await
    }

    async fn ipv4_lookup(&self, name: String) -> Result<Lookup, ResolveError> {
        self.lookup(|r| {
            let name = name.clone();
            async move { r.ipv4_lookup(name).await }
        })
        .await
    }

    async fn ipv6_lookup(&self, name: String) -> Result<Lookup, ResolveError> {
        self.lookup(|r| {
            let name = name.clone();
            async move { r.ipv6_lookup(name).await }
        })
        .await
    }

    async fn txt_lookup(&self, name: String) -> Result<Lookup, ResolveError> {
        self.lookup(|r| {
            let name = name.clone();
            async move { r.txt_lookup(name).await }
        })
        .await
    }
}

#[cfg(test)]
mod tests {
    use std::{
        net::Ipv4Addr,
        sync::atomic::{AtomicUsize, Ordering},
    };

    use futures::executor::block_on;
    use hickory_resolver::proto::{
        op::Query,
        rr::{Name, RData, RecordType},
    };

    use super::*;

    /// The configuration is a server number. Lookups succeed only through
    /// servers listed in `reachable`, and answer with an address naming the server.
    #[derive(Clone, Default)]
    struct Network {
        config: Arc<Mutex<Option<u8>>>,
        reachable: Arc<Mutex<Vec<u8>>>,
        /// Applied when a lookup fails, to model a network change during the lookup.
        on_failure: Arc<Mutex<Option<u8>>>,
        builds: Arc<AtomicUsize>,
    }

    impl Network {
        fn set(&self, config: Option<u8>, reachable: &[u8]) {
            *self.config.lock() = config;
            *self.reachable.lock() = reachable.to_vec();
        }

        fn resolver(&self) -> Reloading<u8, Server> {
            let config = self.config.clone();
            let network = self.clone();
            Reloading::new(
                move || (*config.lock()).ok_or(ResolveError::Message("no configuration")),
                move |&server| {
                    network.builds.fetch_add(1, Ordering::SeqCst);
                    Ok(Server {
                        id: server,
                        network: network.clone(),
                    })
                },
            )
        }

        fn builds(&self) -> usize {
            self.builds.load(Ordering::SeqCst)
        }
    }

    #[derive(Clone)]
    struct Server {
        id: u8,
        network: Network,
    }

    impl Resolver for Server {
        async fn lookup_ip(&self, name: String) -> Result<LookupIp, ResolveError> {
            self.ipv4_lookup(name).await.map(LookupIp::from)
        }

        async fn ipv4_lookup(&self, name: String) -> Result<Lookup, ResolveError> {
            if !self.network.reachable.lock().contains(&self.id) {
                if let Some(next) = self.network.on_failure.lock().take() {
                    *self.network.config.lock() = Some(next);
                }
                return Err(ResolveError::Message("server unreachable"));
            }
            let query = Query::query(Name::from_ascii(&name).unwrap(), RecordType::A);
            let answer = RData::A(Ipv4Addr::new(192, 0, 2, self.id).into());
            Ok(Lookup::from_rdata(query, answer))
        }

        async fn ipv6_lookup(&self, _: String) -> Result<Lookup, ResolveError> {
            unreachable!()
        }

        async fn txt_lookup(&self, _: String) -> Result<Lookup, ResolveError> {
            unreachable!()
        }
    }

    fn answering_server(resolver: &Reloading<u8, Server>) -> Result<u8, ResolveError> {
        let lookup = block_on(resolver.ipv4_lookup("example.com".into()))?;
        match lookup.answers()[0].data {
            RData::A(ip) => Ok(ip.octets()[3]),
            _ => unreachable!(),
        }
    }

    #[test]
    fn lookups_fail_until_a_configuration_appears() {
        let network = Network::default();
        let resolver = network.resolver();

        assert!(answering_server(&resolver).is_err());
        assert_eq!(network.builds(), 0);

        network.set(Some(1), &[1]);
        assert_eq!(answering_server(&resolver).unwrap(), 1);
    }

    #[test]
    fn unchanged_configuration_reuses_the_resolver() {
        let network = Network::default();
        network.set(Some(1), &[1]);
        let resolver = network.resolver();

        answering_server(&resolver).unwrap();
        answering_server(&resolver).unwrap();
        assert_eq!(network.builds(), 1);
    }

    #[test]
    fn changed_configuration_is_used_by_the_next_lookup() {
        let network = Network::default();
        network.set(Some(1), &[1, 2]);
        let resolver = network.resolver();
        answering_server(&resolver).unwrap();

        network.set(Some(2), &[1, 2]);
        assert_eq!(answering_server(&resolver).unwrap(), 2);
    }

    #[test]
    fn failed_lookup_is_retried_when_the_configuration_changed_meanwhile() {
        let network = Network::default();
        network.set(Some(1), &[1]);
        let resolver = network.resolver();
        answering_server(&resolver).unwrap();

        *network.reachable.lock() = vec![2];
        *network.on_failure.lock() = Some(2);
        assert_eq!(answering_server(&resolver).unwrap(), 2);
    }

    #[test]
    fn failed_lookup_discards_the_resolver_without_retrying() {
        let network = Network::default();
        network.set(Some(1), &[]);
        let resolver = network.resolver();

        assert!(answering_server(&resolver).is_err());
        assert_eq!(network.builds(), 1);

        *network.reachable.lock() = vec![1];
        assert_eq!(answering_server(&resolver).unwrap(), 1);
        assert_eq!(network.builds(), 2);
    }

    #[test]
    fn clones_share_the_resolver() {
        let network = Network::default();
        network.set(Some(1), &[1]);
        let resolver = network.resolver();

        answering_server(&resolver).unwrap();
        answering_server(&resolver.clone()).unwrap();
        assert_eq!(network.builds(), 1);
    }
}
