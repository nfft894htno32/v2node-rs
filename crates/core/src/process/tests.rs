use super::*;

#[cfg(unix)]
use hickory_resolver::proto::{
    op::Message,
    rr::{RData, Record, rdata},
};

#[cfg(unix)]
fn signal(signal: i32) {
    assert_eq!(unsafe { libc::kill(std::process::id() as i32, signal) }, 0);
}

#[cfg(unix)]
fn loopback_dns_reply(request: Message) -> Vec<u8> {
    let mut reply = request.into_response();
    reply.add_answer(Record::from_rdata(
        reply.queries[0].name().clone(),
        300,
        RData::A(rdata::A::new(127, 0, 0, 1)),
    ));
    reply.to_vec().unwrap()
}

#[cfg(unix)]
async fn ntp_reply(
    socket: &tokio::net::UdpSocket,
    request: [u8; 48],
    peer: std::net::SocketAddr,
    offset_secs: u64,
) {
    let mut response = [0; 48];
    response[0] = 0x24;
    response[1] = 1;
    response[3] = (-20i8) as u8;
    response[24..32].copy_from_slice(&request[40..48]);
    let timestamp = (u64::from_be_bytes(request[40..48].try_into().unwrap()) + (offset_secs << 32))
        .to_be_bytes();
    response[32..40].copy_from_slice(&timestamp);
    response[40..48].copy_from_slice(&timestamp);
    socket.send_to(&response, peer).await.unwrap();
}

#[cfg(unix)]
async fn wait_for_socks(address: std::net::SocketAddr) -> tokio::net::TcpStream {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    loop {
        if let Ok(mut stream) = tokio::net::TcpStream::connect(address).await {
            stream.write_all(&[5, 1, 0]).await.unwrap();
            let mut reply = [0; 2];
            stream.read_exact(&mut reply).await.unwrap();
            assert_eq!(reply, [5, 0]);
            return stream;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

#[tokio::test]
async fn ntp_initial_sync_precedes_deferred_certificate_binds() {
    const CHILD: &str = "SHOES_NTP_DEFERRED_BIND_CHILD";
    if std::env::var_os(CHILD).is_none() {
        shoes_test_support::isolated::run_isolated(
            "process::tests::ntp_initial_sync_precedes_deferred_certificate_binds",
            CHILD,
            "1",
        );
        return;
    }
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("config.yaml");
    let occupied = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let challenge = occupied.local_addr().unwrap();
    let ntp = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let old =
        serde_json::json!([{"address": challenge.to_string(), "protocol": {"type": "socks"}}]);
    std::fs::write(&path, old.to_string()).unwrap();
    let paths = [path.to_str().unwrap().to_owned()];
    let previous = prepare(&paths, None).await.unwrap();
    let config = serde_json::json!([
        {"global_settings": {"ntp": {"server": ntp.local_addr().unwrap().to_string(), "timeout_secs": 1}}},
        {"certificate_source": "managed", "type": "acme", "domains": ["proxy.test"],
         "directory_url": "http://127.0.0.1:9/directory", "state_dir": directory.path().join("state"),
         "challenge": {"type": "http01", "listen": [challenge.to_string()]}},
        {"address": "127.0.0.1:0", "protocol": {"type": "tls", "default_tls_target": {
            "certificate_source": "managed", "protocol": {"type": "socks"}}}}
    ]);
    std::fs::write(&path, config.to_string()).unwrap();
    let mut candidate = prepare_tracking(
        &paths,
        config::load_config_files(&paths).await.unwrap(),
        Some(&previous.dns),
        Some(&previous),
        &mut |_, _, _| {},
        &mut None,
    )
    .await
    .unwrap();
    let mut packet = [0; 48];
    assert!(
        tokio::time::timeout(Duration::from_millis(20), ntp.recv_from(&mut packet))
            .await
            .is_err()
    );
    let mut running = RunningServers::default();
    let error = running.start(&mut candidate).await.unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::AddrInUse);
    assert!(error.to_string().contains("HTTP-01 bind"), "{error}");
    tokio::time::timeout(Duration::from_secs(1), ntp.recv_from(&mut packet))
        .await
        .unwrap()
        .unwrap();
    running.shutdown(&[&candidate, &previous]).await.unwrap();
}

async fn load_validated(
    paths: &[String],
    discovered: &mut DiscoverDependencies<'_>,
) -> io::Result<ValidatedConfigs> {
    let configs = config::load_config_files(paths).await?;
    validate_configs(paths, configs, discovered).await
}

#[cfg(unix)]
#[tokio::test]
async fn runtime_reload_retains_a_lost_lease_without_reacquiring_it() {
    for replace_root in [false, true] {
        let directory = tempfile::tempdir().unwrap();
        let root = directory.path().canonicalize().unwrap();
        let cache = root.join("cache");
        let config = root.join("config.yaml");
        std::fs::write(
            &config,
            serde_json::json!([
                {"global_settings": {"rule_cache_dir": cache}},
                {"address":"127.0.0.1:0", "protocol":{"type":"socks"}}
            ])
            .to_string(),
        )
        .unwrap();
        let paths = [config.to_str().unwrap().to_owned()];
        let previous = prepare(&paths, None).await.unwrap();
        if replace_root {
            std::fs::rename(&cache, root.join("moved")).unwrap();
            crate::rule_updater::create_cache_directory(&cache).unwrap();
        } else {
            std::fs::remove_file(cache.join("owner.lock")).unwrap();
        }
        let _other = crate::rule_updater::cache_lease(&cache).unwrap();
        let mut lease = previous.cache_lease.clone();
        let configs = config::load_config_files(&paths).await.unwrap();
        load_candidate(
            &paths,
            configs,
            &mut |_, _, _| {},
            true,
            Some(&previous),
            &mut lease,
            &[],
        )
        .await
        .unwrap();
        assert!(std::sync::Arc::ptr_eq(
            lease.as_ref().unwrap(),
            previous.cache_lease.as_ref().unwrap()
        ));
        let error = lease.unwrap().check().unwrap_err();
        assert!(error.to_string().contains("lease lost"), "{error}");
        load_validated(&paths, &mut |_, _, _| {}).await.unwrap();
    }
}

#[tokio::test]
async fn validation_errors_preserve_io_kind_and_file_context() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("config.yaml");
    let missing = directory.path().join("missing.pem");
    let yaml = serde_yaml::to_string(&serde_json::json!([
        {"pem": "missing", "path": missing}
    ]))
    .unwrap();
    std::fs::write(&path, yaml).unwrap();
    let paths = [path.to_str().unwrap().to_owned()];

    let Err(error) = load_validated(&paths, &mut |_, _, _| {}).await else {
        panic!("missing PEM file must reject");
    };
    assert_eq!(error.kind(), io::ErrorKind::NotFound);
    let diagnostic = error.to_string();
    assert!(
        diagnostic.contains(&format!("Could not validate config files {paths:?}:")),
        "{diagnostic}"
    );
    assert!(
        diagnostic.contains("Failed to read PEM file"),
        "{diagnostic}"
    );
}

#[tokio::test]
async fn unchanged_tcp_socket_queues_connections_between_generations() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    tokio::time::timeout(Duration::from_secs(5), async {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("config.yaml");
        let reservation = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = reservation.local_addr().unwrap();
        drop(reservation);
        std::fs::write(
            &path,
            format!("- address: '{address}'\n  protocol: {{type: socks}}\n"),
        )
        .unwrap();
        let paths = [path.to_str().unwrap().to_owned()];
        let mut previous = prepare(&paths, None).await.unwrap();
        let mut running = RunningServers::default();
        running.start(&mut previous).await.unwrap();
        let mut next = prepare(&paths, Some(&previous.dns)).await.unwrap();
        next.tcp = TcpListeners::prepare(&next.validated.configs, &previous.tcp, &[]).unwrap();
        running.stop().await;
        previous.tcp.retain_shared(&next.tcp);
        let mut queued = tokio::net::TcpStream::connect(address).await.unwrap();
        queued.write_all(&[5, 1, 0]).await.unwrap();
        drop(previous);
        assert!(std::net::TcpListener::bind(address).is_err());
        running.start(&mut next).await.unwrap();
        let mut response = [0; 2];
        assert!(
            tokio::time::timeout(Duration::from_millis(50), queued.read_exact(&mut response))
                .await
                .is_err()
        );
        next.tcp.activate();
        queued.read_exact(&mut response).await.unwrap();
        assert_eq!(response, [5, 0]);
        drop(queued);
        running.shutdown(&[&next]).await.unwrap();
        drop(next);
        crate::socket_util::new_tcp_listener(address, 128, None).unwrap();
    })
    .await
    .unwrap();
}

#[cfg(unix)]
#[tokio::test]
async fn rejected_or_cancelled_activation_does_not_admit_candidate_dns_flows() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    tokio::time::timeout(Duration::from_secs(10), async {
        for shutdown in [false, true] {
            let directory = tempfile::tempdir().unwrap();
            let path = directory.path().join("config.yaml");
            let paths = [path.to_str().unwrap().to_owned()];
            std::fs::write(
                &path,
                "- address: '127.0.0.1:0'\n  protocol: {type: socks}\n",
            )
            .unwrap();
            let mut previous = prepare(&paths, None).await.unwrap();
            let mut running = RunningServers::default();
            running.start(&mut previous).await.unwrap();

            let reservation = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let address = reservation.local_addr().unwrap();
            drop(reservation);
            let unix_path = directory.path().join("listener.sock");
            std::fs::write(
                &path,
                serde_json::json!([
                    {"dns_group":"candidate", "dns_servers":"udp://127.0.0.1:9", "fake_ip":{
                        "state_file":directory.path().join("state.json"), "max_entries":16
                    }},
                    {"address":address.to_string(), "protocol":{"type":"socks"},
                     "dns":{"servers":"candidate"}},
                    {"path":unix_path, "protocol":{"type":"socks"},
                     "dns":{"servers":"candidate"}}
                ])
                .to_string(),
            )
            .unwrap();
            let mut candidate = prepare(&paths, Some(&previous.dns)).await.unwrap();
            let resolver =
                std::sync::Arc::downgrade(&candidate.dns.get_by_name("candidate").unwrap());
            candidate.tcp =
                TcpListeners::prepare(&candidate.validated.configs, &previous.tcp, &[]).unwrap();
            running.stop().await;
            previous.tcp.retain_shared(&candidate.tcp);
            running.start(&mut candidate).await.unwrap();
            let mut tcp = tokio::net::TcpStream::connect(address).await.unwrap();
            let mut unix = tokio::net::UnixStream::connect(&unix_path).await.unwrap();
            // Pipelined negotiation would open a lease-owning DNS stream without the gate.
            let request = [5, 1, 0, 5, 1, 0, 1, 198, 18, 0, 1, 0, 53];
            tcp.write_all(&request).await.unwrap();
            unix.write_all(&request).await.unwrap();
            for stream in [
                &mut tcp as &mut dyn crate::async_stream::AsyncStream,
                &mut unix,
            ] {
                assert!(
                    tokio::time::timeout(Duration::from_millis(50), stream.read_u8())
                        .await
                        .is_err(),
                    "uncommitted listener admitted a flow"
                );
            }
            if shutdown {
                running.shutdown(&[&previous, &candidate]).await.unwrap();
            } else {
                // Covers failure after listener startup but before activation commits.
                running
                    .discard_candidate(&mut previous, &mut candidate)
                    .await
                    .unwrap();
                running.start_retry(&mut previous).await.unwrap();
                running.commit_activation(&previous, None).await.unwrap();
            }
            drop(candidate);
            assert!(resolver.upgrade().is_none());

            // Queued clients stay open while the same persistent pool is acquired again.
            let mut next = prepare(&paths, Some(&previous.dns)).await.unwrap();
            running.stop().await;
            next.tcp = TcpListeners::prepare(&next.validated.configs, &previous.tcp, &[]).unwrap();
            running.start(&mut next).await.unwrap();
            let mut queued = tokio::net::UnixStream::connect(&unix_path).await.unwrap();
            queued.write_all(&[5, 1, 0]).await.unwrap();
            next.tcp.activate();
            let mut response = [0; 2];
            queued.read_exact(&mut response).await.unwrap();
            assert_eq!(response, [5, 0]);
            drop((tcp, unix, queued));
            running.shutdown(&[&previous, &next]).await.unwrap();
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn activation_discards_candidate_identity_events_but_preserves_reload_events() {
    tokio::time::timeout(Duration::from_secs(5), async {
        let directory = tempfile::tempdir().unwrap();
        let config = directory.path().join("config.yaml");
        let cert = directory.path().join("cert.pem");
        let key = directory.path().join("key.pem");
        let trust = directory.path().join("ca.pem");
        let pair = rcgen::generate_simple_self_signed(vec!["proxy.test".into()]).unwrap();
        std::fs::write(&cert, pair.cert.pem()).unwrap();
        std::fs::write(&key, pair.signing_key.serialize_pem()).unwrap();
        std::fs::write(&trust, pair.cert.pem()).unwrap();
        std::fs::write(
            &config,
            serde_yaml::to_string(&serde_json::json!([
                {"address": "127.0.0.1:18443", "protocol": {"type": "tls", "default_tls_target": {
                    "cert": cert, "key": key, "protocol": {"type": "socks"}
                }}}
            ]))
            .unwrap(),
        )
        .unwrap();
        let paths = [config.to_str().unwrap().to_owned()];
        let (tx, mut changes) = mpsc::channel(1);
        let mut watches = ConfigWatches::new(&paths, tx, false).unwrap();
        let validated = load_validated(&paths, &mut |reload, recovery, root| {
            assert!(!reload.contains(&cert) && !reload.contains(&key));
            assert!(recovery.contains(&cert) && recovery.contains(&key));
            watches.discovered(reload, recovery, root);
        })
        .await
        .unwrap();
        // Native fixture-creation events can arrive after watch registration.
        // Settle both setup queues before isolating the deliberate key write.
        let contents = std::fs::read(&config).unwrap();
        std::fs::write(&config, contents).unwrap();
        changes.recv().await.unwrap();
        while tokio::time::timeout(Duration::from_millis(100), watches.changed(&mut changes))
            .await
            .is_ok()
        {}
        assert!(changes.is_empty());
        assert!(watches.recovery_changes.is_empty());
        // A renewal while preparation is still in progress must not leak into
        // the active reload queue, even if a notifier callback arrives late.
        let late_callback = watches.recovery_tx.clone();
        std::fs::write(&key, pair.signing_key.serialize_pem()).unwrap();
        while watches.recovery_changes.is_empty() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(changes.is_empty());
        watches.activated(&validated.reload_files);
        assert!(late_callback.try_send(()).is_err());
        assert!(
            tokio::time::timeout(Duration::from_millis(100), watches.changed(&mut changes))
                .await
                .is_err()
        );

        for changed in [&config, &trust] {
            watches.discovered(
                std::slice::from_ref(&trust),
                &[cert.clone(), key.clone()],
                None,
            );
            let contents = std::fs::read(changed).unwrap();
            std::fs::write(changed, contents).unwrap();
            while changes.is_empty() {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            watches.activated(std::slice::from_ref(&trust));
            assert!(
                changes.try_recv().is_ok(),
                "activation must retain YAML and reload-only dependency events"
            );
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn dependencies_are_discovered_before_the_candidate_reads_them() {
    let dir = tempfile::tempdir().unwrap();
    let source = dir.path().join("local.json");
    let config = dir.path().join("config.yaml");
    std::fs::write(
        &source,
        r#"{"version":1,"rules":[{"domain":["example.com"]}]}"#,
    )
    .unwrap();
    std::fs::write(
        &config,
        serde_json::json!([{
            "address": "127.0.0.1:0", "protocol": {"type": "socks"},
            "rules": [{"path": source, "action": "block"}]
        }])
        .to_string(),
    )
    .unwrap();
    let paths = [config.to_str().unwrap().to_owned()];
    let configs = config::load_config_files(&paths).await.unwrap();
    let error = load_candidate(
        &paths,
        configs,
        &mut |paths, _, _| {
            assert!(paths.contains(&source));
            std::fs::write(&source, "invalid").unwrap();
        },
        true,
        None,
        &mut None,
        &[],
    )
    .await
    .err()
    .unwrap();
    assert!(error.to_string().contains("rule source"), "{error}");
}

#[cfg(unix)]
#[tokio::test]
async fn rejected_candidate_and_recovery_watches_exclude_managed_caches() {
    let directory = tempfile::tempdir().unwrap();
    let root = directory.path().join("cache");
    std::fs::create_dir(&root).unwrap();
    let cache = root.join("rules.json");
    let alias = directory.path().join("alias.json");
    std::fs::write(&cache, "old").unwrap();
    std::os::unix::fs::symlink(&cache, &alias).unwrap();
    let config = directory.path().join("config.yaml");
    std::fs::write(&config, "config").unwrap();
    let (tx, mut changes) = mpsc::channel(1);
    let mut watches = ConfigWatches::new(&[config.to_str().unwrap().into()], tx, false).unwrap();
    watches.discovered(
        std::slice::from_ref(&alias),
        std::slice::from_ref(&cache),
        Some(&root),
    );
    // FSEvents can deliver fixture-creation events after watch registration.
    tokio::time::timeout(Duration::from_secs(3), async {
        std::fs::write(&config, "ready").unwrap();
        changes.recv().await.unwrap();
        while tokio::time::timeout(Duration::from_millis(100), watches.changed(&mut changes))
            .await
            .is_ok()
        {}
    })
    .await
    .unwrap();
    std::fs::write(&cache, "new").unwrap();
    assert!(
        tokio::time::timeout(Duration::from_millis(250), watches.changed(&mut changes))
            .await
            .is_err()
    );
    std::fs::write(&config, "changed").unwrap();
    tokio::time::timeout(Duration::from_secs(3), watches.changed(&mut changes))
        .await
        .unwrap();
}

#[tokio::test(start_paused = true)]
async fn reload_debounce_includes_candidate_recovery_events() {
    let (tx, mut changes) = mpsc::channel(1);
    let mut watches = ConfigWatches::new(&[], tx.clone(), true).unwrap();
    let recovery = watches.recovery_tx.clone();
    let task = tokio::spawn(async move { watches.debounce(&mut changes).await });
    tokio::task::yield_now().await;
    for sender in [tx, recovery] {
        tokio::time::advance(Duration::from_secs(4)).await;
        assert!(!task.is_finished());
        sender.send(()).await.unwrap();
        tokio::task::yield_now().await;
    }
    tokio::time::advance(Duration::from_secs(4)).await;
    assert!(!task.is_finished());
    tokio::time::advance(Duration::from_secs(1)).await;
    task.await.unwrap();
}

#[cfg(unix)]
#[tokio::test]
async fn fake_dns_rejected_reload_keeps_inherited_guards_without_freezing_live_pool() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("config.yaml");
    let paths = [path.to_str().unwrap().to_owned()];
    std::fs::write(
        &path,
        r#"[{"dns_group":"fake","dns_servers":"udp://127.0.0.1:9","fake_ip":true}]"#,
    )
    .unwrap();
    let live = prepare(&paths, None).await.unwrap();
    let context = live
        .dns
        .get_by_name("fake")
        .unwrap()
        .fake_dns_context()
        .unwrap();
    context.allocate("before.example", false).unwrap();
    std::fs::write(
        &path,
        r#"[{"dns_group":"ordinary","dns_servers":"udp://198.18.0.5:53"}]"#,
    )
    .unwrap();
    load_validated(&paths, &mut |_, _, _| {}).await.unwrap();
    let error = prepare(&paths, Some(&live.dns)).await.err().unwrap();
    assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
    assert!(
        error
            .to_string()
            .contains("running configuration until restart")
    );
    context.allocate("after.example", false).unwrap();
}

#[tokio::test]
async fn fake_dns_removed_context_rejects_forwarding_and_override_reload_targets() {
    use serde_json::json;

    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("config.yaml");
    let paths = [path.to_str().unwrap().to_owned()];
    std::fs::write(
        &path,
        r#"[{"dns_group":"fake","dns_servers":"udp://127.0.0.1:9","fake_ip":true}]"#,
    )
    .unwrap();
    let live = prepare(&paths, None).await.unwrap();
    std::fs::write(&path, "[]").unwrap();
    let removed = prepare(&paths, Some(&live.dns)).await.unwrap();
    assert!(!removed.dns.forbidden_ranges().is_empty());

    for server in [
        json!({"address":"127.0.0.1:1080", "protocol":{"type":"forward", "targets":["198.18.0.5:443"]}}),
        json!({"address":"127.0.0.1:1080", "protocol":{"type":"socks"}, "rules":[{
            "masks":"0.0.0.0/0", "action":"allow", "override_address":"198.18.0.5:443"
        }]}),
    ] {
        std::fs::write(&path, json!([server]).to_string()).unwrap();
        load_validated(&paths, &mut |_, _, _| {}).await.unwrap();
        let error = prepare(&paths, Some(&removed.dns)).await.err().unwrap();
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
        assert!(
            error
                .to_string()
                .contains("running configuration until restart")
        );
    }
}

#[tokio::test]
async fn fake_dns_terminal_shutdown_closes_all_registries_after_checkpoint_error() {
    let directory = tempfile::tempdir().unwrap();
    let mut registries = Vec::new();
    let mut contexts = Vec::new();
    for index in 0..2 {
        let path = directory.path().join(format!("config-{index}.yaml"));
        let state = directory.path().join(format!("state-{index}.json"));
        std::fs::write(
            &path,
            serde_json::json!([
                {"dns_group":"fake", "dns_servers":"system", "fake_ip":{"state_file":state}}
            ])
            .to_string(),
        )
        .unwrap();
        let prepared = prepare(&[path.to_str().unwrap().to_owned()], None)
            .await
            .unwrap();
        let context = prepared
            .dns
            .get_by_name("fake")
            .unwrap()
            .fake_dns_context()
            .unwrap();
        context.allocate("before.example", false).unwrap();
        contexts.push(context);
        registries.push(prepared);
    }
    let failed_state = directory.path().join("state-0.json");
    std::fs::remove_file(&failed_state).unwrap();
    std::fs::create_dir(&failed_state).unwrap();
    let marker = std::sync::Arc::new(());
    let owned = marker.clone();
    let mut running = RunningServers::default();
    running.listeners.push(tokio::spawn(async move {
        let _owned = owned;
        std::future::pending::<()>().await;
    }));
    assert!(
        running
            .shutdown(&[&registries[0], &registries[1]])
            .await
            .is_err()
    );
    assert_eq!(std::sync::Arc::strong_count(&marker), 1);
    for context in contexts {
        assert!(context.allocate("after.example", false).is_err());
    }
    let snapshot: serde_json::Value = serde_json::from_reader(
        std::fs::File::open(directory.path().join("state-1.json")).unwrap(),
    )
    .unwrap();
    assert!(
        snapshot["entries"]
            .as_array()
            .unwrap()
            .iter()
            .any(|entry| entry[0] == "before.example")
    );
}

#[tokio::test]
async fn preparation_preserves_ipv6_scope_ids_and_port_ranges() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("config.yaml");
    std::fs::write(
        &path,
        "- address: '[fe80::1%2]:8080-8081'\n  protocol: {type: http}\n",
    )
    .unwrap();
    let prepared = prepare(&[path.to_str().unwrap().to_owned()], None)
        .await
        .unwrap();
    let crate::config::ResolvedConfig::Server(server) = &prepared.validated.configs[0] else {
        panic!()
    };
    let BindLocation::Address(addresses) = &server.bind_location else {
        panic!()
    };
    let resolved: Vec<_> = addresses
        .iter()
        .flat_map(|address| address.to_socket_addrs().unwrap())
        .collect();
    assert_eq!(
        resolved,
        [
            "[fe80::1%2]:8080".parse().unwrap(),
            "[fe80::1%2]:8081".parse().unwrap()
        ]
    );
}

#[tokio::test]
async fn listener_key_diff_and_active_listeners_reuse_or_rebind() {
    use crate::quic_server::QuicVariant;

    let addr1: SocketAddr = "127.0.0.1:19443".parse().unwrap();
    let addr2: SocketAddr = "127.0.0.1:19444".parse().unwrap();

    // Key equality matrix
    assert_eq!(ListenerKey::Tcp(addr1), ListenerKey::Tcp(addr1));
    assert_ne!(ListenerKey::Tcp(addr1), ListenerKey::Tcp(addr2));
    assert_ne!(ListenerKey::TcpEphemeral(1), ListenerKey::TcpEphemeral(2));
    assert_eq!(
        ListenerKey::Quic {
            addr: addr1,
            variant: QuicVariant::Hysteria2,
            salamander: Some("pw1".into()),
            num_endpoints: 1,
        },
        ListenerKey::Quic {
            addr: addr1,
            variant: QuicVariant::Hysteria2,
            salamander: Some("pw1".into()),
            num_endpoints: 1,
        }
    );
    assert_ne!(
        ListenerKey::Quic {
            addr: addr1,
            variant: QuicVariant::Hysteria2,
            salamander: Some("pw1".into()),
            num_endpoints: 1,
        },
        ListenerKey::Quic {
            addr: addr1,
            variant: QuicVariant::TuicV5,
            salamander: Some("pw1".into()),
            num_endpoints: 1,
        }
    );
    assert_ne!(
        ListenerKey::Quic {
            addr: addr1,
            variant: QuicVariant::Hysteria2,
            salamander: Some("pw1".into()),
            num_endpoints: 1,
        },
        ListenerKey::Quic {
            addr: addr1,
            variant: QuicVariant::Hysteria2,
            salamander: Some("pw2".into()),
            num_endpoints: 1,
        }
    );
    assert_ne!(
        ListenerKey::SsUdp {
            addr: addr1,
            cipher_name: "2022-blake3-aes-128-gcm",
            psk_digest: [1u8; 32],
        },
        ListenerKey::SsUdp {
            addr: addr1,
            cipher_name: "2022-blake3-chacha20-poly1305",
            psk_digest: [1u8; 32],
        }
    );

    // Live ActiveListeners diff: unchanged TCP listener stays in `reused_updates`; changed port rebinds;
    // invalid candidate config is rejected by `prepare()` without mutating `ActiveListeners`.
    let tcp_a = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port_a = tcp_a.local_addr().unwrap().port();
    drop(tcp_a);
    let tcp_b = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port_b = tcp_b.local_addr().unwrap().port();
    drop(tcp_b);
    let tcp_c = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port_c = tcp_c.local_addr().unwrap().port();
    drop(tcp_c);

    let dir = tempfile::tempdir().unwrap();
    let cfg_path = dir.path().join("diff.yaml");
    std::fs::write(
        &cfg_path,
        format!(
            "- address: 127.0.0.1:{port_a}\n  protocol: {{type: http}}\n- address: 127.0.0.1:{port_b}\n  protocol: {{type: socks}}\n"
        ),
    )
    .unwrap();
    let path_str = cfg_path.to_str().unwrap().to_owned();
    let mut initial = prepare(&[path_str.clone()], None).await.unwrap();
    let mut active = ActiveListeners::default();
    let admission = CancellationToken::new();
    let retirements = crate::listener_tasks::QuicRetirements::default();

    let desired_initial = active.collect_desired(&mut initial).unwrap();
    let diff_initial = active.plan_diff(&desired_initial).unwrap();
    assert_eq!(diff_initial.new_keys.len(), 2);
    assert!(diff_initial.reused_updates.is_empty());
    let bound = ActiveListeners::bind_subset(
        &desired_initial,
        &diff_initial.new_keys,
        &admission,
        &retirements,
    )
    .await
    .unwrap();
    active.entries.extend(bound);
    let key_a = ListenerKey::Tcp(SocketAddr::from(([127, 0, 0, 1], port_a)));
    let key_b = ListenerKey::Tcp(SocketAddr::from(([127, 0, 0, 1], port_b)));
    assert!(active.entries.contains_key(&key_a));
    assert!(active.entries.contains_key(&key_b));

    // Invalid candidate update must fail during `prepare()` without touching `active.entries`.
    std::fs::write(&cfg_path, "- address: [not-a-valid-address\n").unwrap();
    assert!(prepare(&[path_str.clone()], Some(&initial.dns)).await.is_err());
    assert_eq!(active.entries.len(), 2);
    assert!(active.entries.contains_key(&key_a));
    assert!(active.entries.contains_key(&key_b));

    // Candidate changing port_b -> port_c while keeping port_a (changing protocol http -> socks):
    // key_a is reused in-place (`reused_updates`), key_b is in `removed_keys`, key_c is in `new_keys`.
    std::fs::write(
        &cfg_path,
        format!(
            "- address: 127.0.0.1:{port_a}\n  protocol: {{type: socks}}\n- address: 127.0.0.1:{port_c}\n  protocol: {{type: socks}}\n"
        ),
    )
    .unwrap();
    let mut updated = prepare(&[path_str], Some(&initial.dns)).await.unwrap();
    let desired_updated = active.collect_desired(&mut updated).unwrap();
    let diff_updated = active.plan_diff(&desired_updated).unwrap();
    assert_eq!(diff_updated.reused_updates.len(), 1);
    assert_eq!(diff_updated.removed_keys, vec![key_b]);
    let key_c = ListenerKey::Tcp(SocketAddr::from(([127, 0, 0, 1], port_c)));
    assert!(diff_updated.new_keys.contains(&key_c));

    active.stop_all().await;
}
