use std::io;
use std::sync::Arc;

use arc_swap::ArcSwap;
use quinn::crypto::rustls::QuicServerConfig;
use quinn::crypto::{Keys, ServerConfig, Session, UnsupportedVersion};
use quinn_proto::transport_parameters::TransportParameters;

use super::Source;

struct CachedQuicConfig {
    digest: Option<Vec<u8>>,
    config: Arc<QuicServerConfig>,
}

struct RotatingQuicConfig {
    base: Arc<rustls::ServerConfig>,
    initial: QuicServerConfig,
    source: Arc<Source>,
    cached: ArcSwap<CachedQuicConfig>,
}

pub(crate) fn quic_config(
    base: Arc<rustls::ServerConfig>,
    source: Option<Arc<Source>>,
) -> io::Result<Arc<dyn ServerConfig>> {
    let initial = QuicServerConfig::try_from(base.clone()).map_err(io::Error::other)?;
    Ok(match source {
        Some(source) => {
            let active = source.active_material();
            let digest = active.as_ref().map(|m| m.digest.clone());
            let config = Arc::new(
                QuicServerConfig::try_from(source.snapshot(&base)).map_err(io::Error::other)?,
            );
            Arc::new(RotatingQuicConfig {
                base,
                initial,
                source,
                cached: ArcSwap::from_pointee(CachedQuicConfig { digest, config }),
            })
        }
        None => Arc::new(initial),
    })
}

impl ServerConfig for RotatingQuicConfig {
    fn initial_keys(
        &self,
        version: u32,
        dst_cid: &quinn::ConnectionId,
    ) -> Result<Keys, UnsupportedVersion> {
        self.initial.initial_keys(version, dst_cid)
    }

    fn retry_tag(
        &self,
        version: u32,
        orig_dst_cid: &quinn::ConnectionId,
        packet: &[u8],
    ) -> [u8; 16] {
        self.initial.retry_tag(version, orig_dst_cid, packet)
    }

    fn start_session(
        self: Arc<Self>,
        version: u32,
        params: &TransportParameters,
    ) -> Box<dyn Session> {
        let active = self.source.active_material();
        let active_digest = active.as_ref().map(|m| m.digest.as_slice());
        let cached = self.cached.load();
        let config = if cached.digest.as_deref() == active_digest {
            Arc::clone(&cached.config)
        } else {
            drop(cached);
            // Cipher suites and protocol versions are unchanged from the validated base.
            let rebuilt = Arc::new(
                QuicServerConfig::try_from(self.source.snapshot(&self.base))
                    .expect("certificate snapshot preserves QUIC crypto policy"),
            );
            self.cached.store(Arc::new(CachedQuicConfig {
                digest: active_digest.map(ToOwned::to_owned),
                config: Arc::clone(&rebuilt),
            }));
            rebuilt
        };
        config.start_session(version, params)
    }
}
