use std::sync::Arc;

use async_trait::async_trait;
use aws_lc_rs::digest::SHA224;
use log::debug;
use subtle::ConstantTimeEq;
#[cfg(test)]
use tokio::io::AsyncWriteExt;

use crate::address::Address;
use crate::async_stream::AsyncStream;
use crate::client_proxy_selector::{
    ClientProxySelector, LiveResolver, LiveSelector, ResolverSource, SelectorSource,
};
use crate::config::ShadowsocksConfig;
use crate::h2mux::{MUX_DESTINATION_HOST, MUX_DESTINATION_PORT, handle_h2mux_session_live};
use crate::resolver::Resolver;
use crate::shadowsocks::{
    DefaultKey, ShadowsocksCipher, ShadowsocksKey, ShadowsocksStream, ShadowsocksStreamType,
};
use crate::socks_handler::{CMD_CONNECT, CMD_UDP_ASSOCIATE, read_location};
use crate::stream_reader::StreamReader;
use crate::tcp::tcp_handler::{TcpServerHandler, TcpServerSetupResult};

#[derive(Debug)]
struct ShadowsocksData {
    cipher: ShadowsocksCipher,
    key: Arc<Box<dyn ShadowsocksKey>>,
}

#[derive(Debug)]
pub struct TrojanTcpHandler {
    password_hash: Box<[u8]>,
    // tunnix: multi-user store registered under the configured password
    store: Option<Arc<crate::tunnix::UserStore>>,
    shadowsocks_data: Option<ShadowsocksData>,
    /// Proxy selector for server handler use. None when used as client handler.
    proxy_selector: Option<Arc<ClientProxySelector>>,
    live_selector: Option<LiveSelector>,
    /// DNS resolver for h2mux sessions. None when used as client handler.
    resolver: Option<Arc<dyn Resolver>>,
    live_resolver: Option<LiveResolver>,
}

impl TrojanTcpHandler {
    /// Create a new handler for server use (with proxy_selector for routing)
    pub fn new_server(
        password: &str,
        shadowsocks_config: &Option<ShadowsocksConfig>,
        proxy_selector: Arc<ClientProxySelector>,
        resolver: Arc<dyn Resolver>,
    ) -> Self {
        Self::new_inner(
            password,
            shadowsocks_config,
            Some(proxy_selector),
            Some(resolver),
        )
    }

    fn new_inner(
        password: &str,
        shadowsocks_config: &Option<ShadowsocksConfig>,
        proxy_selector: Option<Arc<ClientProxySelector>>,
        resolver: Option<Arc<dyn Resolver>>,
    ) -> Self {
        let password_hash = create_password_hash(password);
        let shadowsocks_data = shadowsocks_config.as_ref().map(|config| match config {
            ShadowsocksConfig::Legacy {
                cipher,
                password: shadowsocks_password,
            } => {
                let key: Arc<Box<dyn ShadowsocksKey>> = Arc::new(Box::new(DefaultKey::new(
                    shadowsocks_password,
                    cipher.algorithm().key_len(),
                )));
                ShadowsocksData {
                    cipher: *cipher,
                    key,
                }
            }
            ShadowsocksConfig::Aead2022 { .. } => {
                panic!("Trojan does not support shadowsocks 2022 ciphers (checked during config validation)")
            }
        });

        Self {
            store: proxy_selector
                .as_ref()
                .and_then(|_| crate::tunnix::lookup_store(password)),
            password_hash,
            shadowsocks_data,
            proxy_selector,
            live_selector: None,
            resolver,
            live_resolver: None,
        }
    }

    pub(crate) fn with_live(
        mut self,
        live_selector: Option<LiveSelector>,
        live_resolver: Option<LiveResolver>,
    ) -> Self {
        self.live_selector = live_selector;
        self.live_resolver = live_resolver;
        self
    }

    fn selector_source(&self) -> SelectorSource {
        match &self.live_selector {
            Some(live) => SelectorSource::Live(live.clone()),
            None => SelectorSource::Static(
                self.proxy_selector
                    .clone()
                    .expect("proxy_selector required for server handler"),
            ),
        }
    }

    fn resolver_source(&self) -> ResolverSource {
        match &self.live_resolver {
            Some(live) => ResolverSource::Live(live.clone()),
            None => ResolverSource::Static(
                self.resolver
                    .clone()
                    .expect("resolver required for h2mux"),
            ),
        }
    }
}

#[async_trait]
impl TcpServerHandler for TrojanTcpHandler {
    async fn setup_server_stream(
        &self,
        mut server_stream: Box<dyn AsyncStream>,
    ) -> std::io::Result<TcpServerSetupResult> {
        if let Some(ShadowsocksData {
            ref cipher,
            ref key,
        }) = self.shadowsocks_data
        {
            server_stream = Box::new(ShadowsocksStream::new(
                server_stream,
                ShadowsocksStreamType::Aead,
                cipher.algorithm(),
                cipher.salt_len(),
                key.clone(),
                None,
            ));
        }

        let mut stream_reader = StreamReader::new_with_buffer_size(400);

        // read the entire line rather than exactly 56 bytes, so that we can masquerade as an HTTP server
        // and handle the request as if it were a HTTP request.
        // TODO: implement http response
        let received_hash = stream_reader.read_line_bytes(&mut server_stream).await?;
        if let Some(store) = &self.store {
            // tunnix: multi-user lookup by SHA-224 hex of the user's password.
            let index = store.derived("trojan-sha224", trojan_user_key);
            match index.map.get(received_hash) {
                Some(user) => crate::tunnix::bind_user(store, user)?,
                None => return Err(std::io::Error::other("Invalid password hash")),
            }
        } else if received_hash.len() != self.password_hash.len() {
            return Err(std::io::Error::other(format!(
                "Invalid password hash length, expected {}, got {}",
                self.password_hash.len(),
                received_hash.len()
            )));
        }

        // Use constant-time comparison to prevent timing attacks
        else if self.password_hash.ct_eq(received_hash).unwrap_u8() == 0 {
            return Err(std::io::Error::other("Invalid password hash"));
        }

        let command_type = stream_reader.read_u8(&mut server_stream).await?;

        if command_type == CMD_UDP_ASSOCIATE {
            // tunnix: Trojan UDP, one frame per datagram with its own destination.
            let _ = read_location(&mut server_stream, &mut stream_reader).await?;
            let request_suffix = stream_reader.read_u16_be(&mut server_stream).await?;
            if request_suffix != 0x0d0a {
                return Err(std::io::Error::other(format!(
                    "Invalid request suffix bytes {request_suffix}"
                )));
            }
            let initial = stream_reader.unparsed_data_owned();
            let mut udp_stream = crate::uot::PacketAddrStream::new_trojan(server_stream);
            if let Some(initial) = initial {
                udp_stream.feed_initial_data(&initial);
            }
            return Ok(TcpServerSetupResult::MultiDirectionalUdp {
                need_initial_flush: false,
                stream: Box::new(udp_stream),
                proxy_selector: self.selector_source(),
            });
        }

        if command_type != CMD_CONNECT {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!("Invalid command code: {command_type}"),
            ));
        }

        let remote_location = read_location(&mut server_stream, &mut stream_reader).await?;

        let request_suffix = stream_reader.read_u16_be(&mut server_stream).await?;
        if request_suffix != 0x0d0a {
            return Err(std::io::Error::other(format!(
                "Invalid request suffix bytes {request_suffix}"
            )));
        }

        // Checks for h2mux magic destination
        if let Address::Hostname(host) = remote_location.address()
            && host == MUX_DESTINATION_HOST
            && remote_location.port() == MUX_DESTINATION_PORT
        {
            let proxy_selector = self.selector_source();
            let resolver = self.resolver_source();

            let initial_data = stream_reader.unparsed_data_owned();

            return Ok(TcpServerSetupResult::Session(Box::pin(async move {
                if let Err(e) = handle_h2mux_session_live(
                    server_stream,
                    initial_data,
                    false,
                    proxy_selector,
                    resolver,
                )
                .await
                {
                    debug!("Trojan h2mux session ended: {}", e);
                }
            })));
        }

        Ok(TcpServerSetupResult::TcpForward {
            remote_location,
            stream: server_stream,
            need_initial_flush: false,
            connection_success_response: None,
            connection_failure_response: None,
            initial_remote_data: stream_reader.unparsed_data_owned(),
            proxy_selector: self
                .proxy_selector
                .clone()
                .expect("proxy_selector required for server handler"),
        })
    }
}

fn trojan_user_key(user: &crate::tunnix::User) -> Option<Vec<u8>> {
    Some(create_password_hash(&user.uuid).into_vec())
}

fn create_password_hash(password: &str) -> Box<[u8]> {
    let digest = aws_lc_rs::digest::digest(&SHA224, password.as_bytes());
    let hash_bytes = digest.as_ref();
    let mut hex_str = String::with_capacity(hash_bytes.len() * 2);
    for b in hash_bytes {
        hex_str.push_str(&format!("{b:02x}"));
    }
    let hex_bytes = hex_str.into_bytes().into_boxed_slice();
    if hex_bytes.len() != 56 {
        panic!(
            "Invalid password hash length, expected 56, got {}",
            hex_bytes.len()
        );
    }
    hex_bytes
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::address::NetLocation;
    use crate::resolver::NativeResolver;
    use crate::socks_handler::write_location_to_vec;
    use std::io::ErrorKind;
    use tokio::io::AsyncReadExt;

    fn handler() -> TrojanTcpHandler {
        TrojanTcpHandler::new_server(
            "password",
            &None,
            Arc::new(ClientProxySelector::new(vec![])),
            Arc::new(NativeResolver::new()),
        )
    }

    fn request(location: &NetLocation) -> Vec<u8> {
        // SHA-224("password"), independently fixed to verify client wire encoding too.
        let mut request =
            b"d63dc919e201d7bc4c825630d2cf25fdc93d4b2f0d46706d29038d01\r\n\x01".to_vec();
        request.extend_from_slice(&write_location_to_vec(location).unwrap());
        request.extend_from_slice(b"\r\n");
        request
    }

    #[tokio::test]
    async fn ordinary_connect_preserves_coalesced_payload() {
        let location = NetLocation::from_str("example.com:443", None).unwrap();
        let mut request = request(&location);
        request.extend_from_slice(b"payload");
        let (mut client, server) = tokio::io::duplex(1024);
        client.write_all(&request).await.unwrap();
        client.shutdown().await.unwrap();
        let result = handler()
            .setup_server_stream(Box::new(server))
            .await
            .unwrap();
        let TcpServerSetupResult::TcpForward {
            remote_location,
            initial_remote_data,
            connection_success_response,
            need_initial_flush,
            ..
        } = result
        else {
            panic!("expected TCP forwarding");
        };
        assert_eq!(remote_location, location);
        assert_eq!(initial_remote_data.as_deref(), Some(&b"payload"[..]));
        assert!(connection_success_response.is_none());
        assert!(!need_initial_flush);
    }

    #[tokio::test]
    async fn malformed_requests_never_produce_forwarding_work() {
        let valid = request(&NetLocation::from_str("example.com:443", None).unwrap());
        let mut cases = vec![(b"short\r\n".to_vec(), ErrorKind::Other)];
        let mut wrong_hash = valid.clone();
        wrong_hash[0] = b'0';
        cases.push((wrong_hash, ErrorKind::Other));
        // tunnix: UDP associate is supported, so only unknown commands are rejected.
        for command in [0xff] {
            let mut request = valid.clone();
            request[58] = command;
            cases.push((request, ErrorKind::InvalidInput));
        }
        let mut bad_address = valid.clone();
        bad_address[59] = 0xff;
        cases.push((bad_address, ErrorKind::InvalidInput));
        cases.push((valid[..62].to_vec(), ErrorKind::ConnectionAborted));
        let mut bad_suffix = valid;
        *bad_suffix.last_mut().unwrap() = b'x';
        cases.push((bad_suffix, ErrorKind::Other));
        for (request, kind) in cases {
            let (mut client, server) = tokio::io::duplex(1024);
            client.write_all(&request).await.unwrap();
            client.shutdown().await.unwrap();
            assert_eq!(
                handler()
                    .setup_server_stream(Box::new(server))
                    .await
                    .err()
                    .unwrap()
                    .kind(),
                kind
            );
        }
    }

    #[tokio::test]
    async fn dropping_unpolled_mux_session_releases_transport() {
        let location = NetLocation::new(
            Address::Hostname(MUX_DESTINATION_HOST.into()),
            MUX_DESTINATION_PORT,
        );
        let (mut client, server) = tokio::io::duplex(1024);
        client.write_all(&request(&location)).await.unwrap();
        client.shutdown().await.unwrap();
        let TcpServerSetupResult::Session(session) = handler()
            .setup_server_stream(Box::new(server))
            .await
            .unwrap()
        else {
            panic!("expected multiplexed session");
        };
        drop(session);
        let mut byte = [0];
        let read = std::pin::pin!(client.read(&mut byte));
        assert!(matches!(
            futures::poll!(read),
            std::task::Poll::Ready(Ok(0))
        ));
    }
}
