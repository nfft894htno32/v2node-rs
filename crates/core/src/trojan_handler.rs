use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll, ready};

use async_trait::async_trait;
use aws_lc_rs::digest::SHA224;
use log::debug;
use subtle::ConstantTimeEq;
use tokio::io::{AsyncWriteExt, ReadBuf};

use crate::address::{Address, NetLocation, ResolvedLocation};
use crate::async_stream::{
    AsyncFlushMessage, AsyncMessageStream, AsyncPing, AsyncReadMessage, AsyncReadTargetedMessage,
    AsyncShutdownMessage, AsyncStream, AsyncWriteMessage, AsyncWriteSourcedMessage,
};
use crate::client_proxy_selector::{
    ClientProxySelector, LiveResolver, LiveSelector, ResolverSource, SelectorSource,
};
use crate::config::ShadowsocksConfig;
use crate::h2mux::{MUX_DESTINATION_HOST, MUX_DESTINATION_PORT, handle_h2mux_session_live};
use crate::resolver::Resolver;
use crate::shadowsocks::{
    DefaultKey, ShadowsocksCipher, ShadowsocksKey, ShadowsocksStream, ShadowsocksStreamType,
};
use crate::socks_handler::{
    CMD_CONNECT, CMD_UDP_ASSOCIATE, read_location, write_location_to_vec,
};
use crate::stream_reader::StreamReader;
use crate::tcp::tcp_handler::{
    TcpClientHandler, TcpClientSetupResult, TcpServerHandler, TcpServerSetupResult,
};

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

/// Trojan outbound client handler (TCP and UDP-over-TCP).
#[derive(Debug)]
pub struct TrojanTcpClientHandler {
    password_hash: Box<[u8]>,
    udp_enabled: bool,
}

impl TrojanTcpClientHandler {
    pub fn new(password: &str, udp_enabled: bool) -> Self {
        Self {
            password_hash: create_password_hash(password),
            udp_enabled,
        }
    }

    fn encode_request(&self, cmd: u8, location: &NetLocation) -> std::io::Result<Vec<u8>> {
        let addr_bytes = write_location_to_vec(location)?;
        let mut req = Vec::with_capacity(self.password_hash.len() + 2 + 1 + addr_bytes.len() + 2);
        req.extend_from_slice(&self.password_hash);
        req.extend_from_slice(b"\r\n");
        req.push(cmd);
        req.extend_from_slice(&addr_bytes);
        req.extend_from_slice(b"\r\n");
        Ok(req)
    }
}

#[async_trait]
impl TcpClientHandler for TrojanTcpClientHandler {
    async fn setup_client_tcp_stream(
        &self,
        mut client_stream: Box<dyn AsyncStream>,
        remote_location: ResolvedLocation,
    ) -> std::io::Result<TcpClientSetupResult> {
        let req = self.encode_request(CMD_CONNECT, remote_location.location())?;
        client_stream.write_all(&req).await?;
        client_stream.flush().await?;
        Ok(TcpClientSetupResult {
            client_stream,
            early_data: None,
        })
    }

    fn supports_udp_over_tcp(&self) -> bool {
        self.udp_enabled
    }

    async fn setup_client_udp_bidirectional(
        &self,
        mut client_stream: Box<dyn AsyncStream>,
        target: ResolvedLocation,
    ) -> std::io::Result<Box<dyn AsyncMessageStream>> {
        if !self.udp_enabled {
            return Err(std::io::Error::new(
                std::io::ErrorKind::Unsupported,
                "Trojan UDP outbound is disabled",
            ));
        }
        let location = target.location().clone();
        let req = self.encode_request(CMD_UDP_ASSOCIATE, &location)?;
        client_stream.write_all(&req).await?;
        client_stream.flush().await?;
        Ok(Box::new(TrojanClientUdpStream {
            inner: crate::uot::PacketAddrStream::new_trojan(client_stream),
            target: location,
        }))
    }
}

struct TrojanClientUdpStream {
    inner: crate::uot::PacketAddrStream<Box<dyn AsyncStream>>,
    target: NetLocation,
}

impl AsyncReadMessage for TrojanClientUdpStream {
    fn poll_read_message(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let _src = ready!(Pin::new(&mut self.inner).poll_read_targeted_message(cx, buf))?;
        Poll::Ready(Ok(()))
    }
}

impl AsyncWriteMessage for TrojanClientUdpStream {
    fn poll_write_message(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<()>> {
        let target = self.target.clone();
        Pin::new(&mut self.inner).poll_write_sourced_message(cx, buf, &target)
    }
}

impl AsyncFlushMessage for TrojanClientUdpStream {
    fn poll_flush_message(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush_message(cx)
    }
}

impl AsyncShutdownMessage for TrojanClientUdpStream {
    fn poll_shutdown_message(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown_message(cx)
    }
}

impl AsyncPing for TrojanClientUdpStream {
    fn supports_ping(&self) -> bool {
        self.inner.supports_ping()
    }

    fn poll_write_ping(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<std::io::Result<bool>> {
        Pin::new(&mut self.inner).poll_write_ping(cx)
    }
}

impl AsyncMessageStream for TrojanClientUdpStream {}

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

    #[tokio::test]
    async fn trojan_client_roundtrips_with_server_tcp_and_udp() {
        use crate::address::ResolvedLocation;
        let location = NetLocation::from_str("example.com:443", None).unwrap();
        let (client_io, server_io) = tokio::io::duplex(4096);
        let client_handler = TrojanTcpClientHandler::new("password", true);
        let server_handler = handler();

        let loc_c = ResolvedLocation::new(location.clone());
        let client_task = tokio::spawn(async move {
            let mut setup = client_handler
                .setup_client_tcp_stream(Box::new(client_io), loc_c)
                .await
                .unwrap();
            setup.client_stream.write_all(b"hello-trojan").await.unwrap();
            setup.client_stream.flush().await.unwrap();
            let mut resp = [0u8; 4];
            setup.client_stream.read_exact(&mut resp).await.unwrap();
            resp
        });
        let server_res = server_handler
            .setup_server_stream(Box::new(server_io))
            .await
            .unwrap();
        let TcpServerSetupResult::TcpForward {
            remote_location,
            mut stream,
            initial_remote_data,
            ..
        } = server_res
        else {
            panic!("expected TcpForward");
        };
        assert_eq!(remote_location, location);
        let mut received = initial_remote_data.unwrap_or_default().to_vec();
        while received.len() < b"hello-trojan".len() {
            let mut tmp = [0u8; 32];
            let n = stream.read(&mut tmp).await.unwrap();
            assert!(n > 0);
            received.extend_from_slice(&tmp[..n]);
        }
        assert_eq!(&received, b"hello-trojan");
        stream.write_all(b"pong").await.unwrap();
        stream.flush().await.unwrap();
        assert_eq!(&client_task.await.unwrap(), b"pong");

        // Now verify real Trojan UDP-over-TCP bidirectional roundtrip!
        let (udp_client_io, udp_server_io) = tokio::io::duplex(4096);
        let client_handler = TrojanTcpClientHandler::new("password", true);
        let server_handler = handler();
        let udp_target = NetLocation::from_str("8.8.8.8:53", None).unwrap();
        let udp_loc_c = ResolvedLocation::new(udp_target.clone());
        let udp_client_task = tokio::spawn(async move {
            let mut msg = client_handler
                .setup_client_udp_bidirectional(Box::new(udp_client_io), udp_loc_c)
                .await
                .unwrap();
            futures::future::poll_fn(|cx| {
                Pin::new(&mut *msg).poll_write_message(cx, b"dns-query")
            })
            .await
            .unwrap();
            futures::future::poll_fn(|cx| Pin::new(&mut *msg).poll_flush_message(cx))
                .await
                .unwrap();
            let mut buf = [0u8; 64];
            let mut read_buf = ReadBuf::new(&mut buf);
            futures::future::poll_fn(|cx| {
                Pin::new(&mut *msg).poll_read_message(cx, &mut read_buf)
            })
            .await
            .unwrap();
            read_buf.filled().to_vec()
        });
        let TcpServerSetupResult::MultiDirectionalUdp {
            stream: mut server_udp,
            ..
        } = server_handler
            .setup_server_stream(Box::new(udp_server_io))
            .await
            .unwrap()
        else {
            panic!("expected MultiDirectionalUdp");
        };
        let mut srv_buf = [0u8; 64];
        let mut srv_read_buf = ReadBuf::new(&mut srv_buf);
        let recv_target = futures::future::poll_fn(|cx| {
            Pin::new(&mut *server_udp).poll_read_targeted_message(cx, &mut srv_read_buf)
        })
        .await
        .unwrap();
        assert_eq!(recv_target, udp_target);
        assert_eq!(srv_read_buf.filled(), b"dns-query");
        futures::future::poll_fn(|cx| {
            Pin::new(&mut *server_udp).poll_write_sourced_message(cx, b"dns-reply", &udp_target)
        })
        .await
        .unwrap();
        futures::future::poll_fn(|cx| Pin::new(&mut *server_udp).poll_flush_message(cx))
            .await
            .unwrap();
        assert_eq!(udp_client_task.await.unwrap(), b"dns-reply");
    }
}
