//! Domain-routed DNS resolver supporting per-domain upstream routes and `skip_fallback`.

use std::fmt::Debug;
use std::future::Future;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use hickory_resolver::proto::op::ResponseCode;

use crate::address::NetLocation;
use crate::resolver::{DnsExchangeFuture, Resolver};
use crate::rules::{Outcome, Predicate, domain};

pub(crate) struct DnsRouteEntry {
    pub predicate: Arc<Predicate>,
    pub resolver: Arc<dyn Resolver>,
    pub skip_fallback: bool,
}

pub(crate) struct DomainRoutedResolver {
    routes: Vec<DnsRouteEntry>,
    default: Arc<dyn Resolver>,
}

impl Debug for DomainRoutedResolver {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DomainRoutedResolver")
            .field("route_count", &self.routes.len())
            .field("default", &self.default)
            .finish()
    }
}

impl DomainRoutedResolver {
    pub(crate) fn new(routes: Vec<DnsRouteEntry>, default: Arc<dyn Resolver>) -> Self {
        Self { routes, default }
    }

    fn extract_query_name(request: &[u8]) -> Option<String> {
        let message = super::message::decode(request).ok()?;
        let query = message.queries.first()?;
        let raw = query.name.to_utf8();
        let trimmed = raw.strip_suffix('.').unwrap_or(&raw);
        domain::normalize(trimmed).ok().map(|s| s.into_owned())
    }

    fn exchange_inner(
        &self,
        request: Vec<u8>,
        deadline: Option<tokio::time::Instant>,
    ) -> DnsExchangeFuture {
        let query_name = Self::extract_query_name(&request);
        let mut matched: Vec<(Arc<dyn Resolver>, bool)> = Vec::new();
        if let Some(name) = &query_name {
            for route in &self.routes {
                if route.predicate.evaluate(Some(name), None, 53) == Outcome::Match {
                    matched.push((Arc::clone(&route.resolver), route.skip_fallback));
                    if route.skip_fallback {
                        break;
                    }
                }
            }
        }
        let default = Arc::clone(&self.default);
        Box::pin(async move {
            let mut last_err = None;
            for (resolver, skip_fallback) in matched {
                let fut = match deadline {
                    Some(d) => resolver.exchange_with_deadline(request.clone(), d),
                    None => resolver.exchange(request.clone()),
                };
                match fut.await {
                    Ok(response) => {
                        if skip_fallback {
                            return Ok(response);
                        }
                        let ok = super::message::decode(&response)
                            .is_ok_and(|msg| msg.metadata.response_code == ResponseCode::NoError);
                        if ok {
                            return Ok(response);
                        }
                    }
                    Err(err) => {
                        if skip_fallback {
                            return Err(err);
                        }
                        last_err = Some(err);
                    }
                }
            }
            let fut = match deadline {
                Some(d) => default.exchange_with_deadline(request, d),
                None => default.exchange(request),
            };
            match fut.await {
                Ok(resp) => Ok(resp),
                Err(err) => Err(last_err.unwrap_or(err)),
            }
        })
    }
}

impl Resolver for DomainRoutedResolver {
    fn request_timeout(&self) -> Option<Duration> {
        let mut total = self.default.request_timeout()?;
        for route in &self.routes {
            total = total.max(route.resolver.request_timeout()?);
        }
        Some(total)
    }

    fn retire(&self) {
        for route in &self.routes {
            route.resolver.retire();
        }
        self.default.retire();
    }

    fn exchange(&self, request: Vec<u8>) -> DnsExchangeFuture {
        self.exchange_inner(request, None)
    }

    fn exchange_with_deadline(
        &self,
        request: Vec<u8>,
        deadline: tokio::time::Instant,
    ) -> DnsExchangeFuture {
        self.exchange_inner(request, Some(deadline))
    }

    fn resolve_location(
        &self,
        location: &NetLocation,
    ) -> Pin<Box<dyn Future<Output = std::io::Result<Vec<SocketAddr>>> + Send>> {
        let hostname = location
            .address()
            .hostname()
            .and_then(|h| domain::normalize(h).ok())
            .map(|s| s.into_owned());
        let port = location.port();
        let mut matched: Vec<(Arc<dyn Resolver>, bool)> = Vec::new();
        if let Some(name) = &hostname {
            for route in &self.routes {
                if route.predicate.evaluate(Some(name), None, port) == Outcome::Match {
                    matched.push((Arc::clone(&route.resolver), route.skip_fallback));
                    if route.skip_fallback {
                        break;
                    }
                }
            }
        }
        let default = Arc::clone(&self.default);
        let location = location.clone();
        Box::pin(async move {
            let mut last_err = None;
            for (resolver, skip_fallback) in matched {
                match resolver.resolve_location(&location).await {
                    Ok(addrs) if !addrs.is_empty() => return Ok(addrs),
                    Ok(empty) => {
                        if skip_fallback {
                            return Ok(empty);
                        }
                        last_err = Some(std::io::Error::other("empty DNS response"));
                    }
                    Err(err) => {
                        if skip_fallback {
                            return Err(err);
                        }
                        last_err = Some(err);
                    }
                }
            }
            match default.resolve_location(&location).await {
                Ok(addrs) => Ok(addrs),
                Err(err) => Err(last_err.unwrap_or(err)),
            }
        })
    }
}
