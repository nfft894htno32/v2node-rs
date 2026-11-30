use std::io;
use std::net::IpAddr;

use ipnetwork::IpNetwork;

use super::{
    ResolvedConfig, ResolvedRuleActionConfig, ResolvedRuleConfig, ResolvedServerProxyConfig,
    ResolvedShadowTlsServerHandshakeConfig, ValidatedConfigs,
};
use crate::address::NetLocation;
use crate::option_util::NoneOrSome;

fn reject(ranges: &[IpNetwork], ip: IpAddr, label: &str) -> io::Result<()> {
    if ranges
        .iter()
        .any(|range| range.contains(ip) || range.contains(ip.to_canonical()))
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("{label} overlaps an active fake IP range or TUN endpoint: {ip}"),
        ));
    }
    Ok(())
}

fn target(ranges: &[IpNetwork], location: &NetLocation, label: &str) -> io::Result<()> {
    if let Some(address) = location.to_socket_addr_nonblocking() {
        reject(ranges, address.ip(), label)?;
    }
    Ok(())
}

fn rules(ranges: &[IpNetwork], rules: &NoneOrSome<ResolvedRuleConfig>) -> io::Result<()> {
    for rule in rules.iter() {
        if let ResolvedRuleActionConfig::Allow {
            override_address: Some(address),
            ..
        } = &rule.action
        {
            target(ranges, address, "rule override")?;
        }
    }
    Ok(())
}

fn protocol(ranges: &[IpNetwork], config: &ResolvedServerProxyConfig) -> io::Result<()> {
    match config {
        ResolvedServerProxyConfig::Tls {
            tls_targets,
            default_tls_target,
            shadowtls_targets,
            reality_targets,
            ..
        } => {
            for target in tls_targets
                .values()
                .chain(default_tls_target.iter().map(|target| target.as_ref()))
            {
                rules(ranges, &target.override_rules)?;
                protocol(ranges, &target.protocol)?;
            }
            for server in shadowtls_targets.values() {
                if let ResolvedShadowTlsServerHandshakeConfig::Remote(handshake) = &server.handshake
                {
                    target(
                        ranges,
                        &handshake.address,
                        "ShadowTLS handshake destination",
                    )?;
                }
                rules(ranges, &server.override_rules)?;
                protocol(ranges, &server.protocol)?;
            }
            for server in reality_targets.values() {
                target(ranges, &server.dest, "Reality fallback destination")?;
                rules(ranges, &server.override_rules)?;
                protocol(ranges, &server.protocol)?;
            }
        }
        ResolvedServerProxyConfig::Vless { fallback, .. }
        | ResolvedServerProxyConfig::Anytls { fallback, .. } => {
            if let Some(address) = fallback {
                target(ranges, address, "authentication fallback destination")?;
            }
        }
        ResolvedServerProxyConfig::PortForward { targets } => {
            for address in targets.iter() {
                target(ranges, address, "port-forward destination")?;
            }
        }
        ResolvedServerProxyConfig::Websocket { targets } => {
            for target in targets.iter() {
                rules(ranges, &target.override_rules)?;
                protocol(ranges, &target.protocol)?;
            }
        }
        ResolvedServerProxyConfig::Xhttp(config) => protocol(ranges, &config.protocol)?,
        ResolvedServerProxyConfig::TcpHttpObfs {
            protocol: inner, ..
        }
        | ResolvedServerProxyConfig::Http2 {
            protocol: inner, ..
        } => protocol(ranges, inner)?,
        _ => {}
    }
    Ok(())
}

pub(super) fn validate(
    config: &mut ValidatedConfigs,
    selection: Option<&crate::control::selection::SelectionView>,
) -> io::Result<()> {
    let pool_ranges: Result<Vec<IpNetwork>, _> = config
        .dns_groups
        .iter()
        .filter_map(|group| group.fake_ip.as_ref())
        .flat_map(|options| options.ipv4_range.iter().chain(options.ipv6_range.iter()))
        .map(|range| range.parse())
        .collect();
    let pool_ranges = pool_ranges.map_err(io::Error::other)?;
    if let Some(ntp) = &config.ntp {
        target(&pool_ranges, &ntp.server, "NTP server")?;
    }
    if pool_ranges.is_empty() {
        return Ok(());
    }

    let forbidden = pool_ranges;
    config.validate_network_endpoints_with_selection(&forbidden, selection)
}

impl ValidatedConfigs {
    pub(crate) fn validate_network_endpoints(&mut self, ranges: &[IpNetwork]) -> io::Result<()> {
        let selection = self
            .catalog
            .as_ref()
            .map(|catalog| catalog.selection.clone());
        self.validate_network_endpoints_with_selection(ranges, selection.as_deref())
    }

    fn validate_network_endpoints_with_selection(
        &mut self,
        ranges: &[IpNetwork],
        selection: Option<&crate::control::selection::SelectionView>,
    ) -> io::Result<()> {
        if let Some(ntp) = &self.ntp {
            target(ranges, &ntp.server, "NTP server")?;
        }
        for source in &self.remote_rules {
            let bootstrap = source
                .download
                .as_ref()
                .map(|download| &download.bootstrap_url)
                .filter(|name| {
                    !self
                        .dns_groups
                        .iter()
                        .any(|group| group.name == name.as_str())
                });
            for value in source.url.iter().chain(bootstrap) {
                if let Ok(url) = url::Url::parse(value) {
                    let ip = match url.host() {
                        Some(url::Host::Ipv4(ip)) => Some(IpAddr::V4(ip)),
                        Some(url::Host::Ipv6(ip)) => Some(IpAddr::V6(ip)),
                        Some(url::Host::Domain(host)) => host.parse::<IpAddr>().ok(),
                        _ => None,
                    };
                    if let Some(ip) = ip {
                        reject(ranges, ip, "rule download/bootstrap endpoint")?;
                    }
                }
            }
        }
        if let Some(selection) = selection {
            let urls = selection
                .automatic
                .0
                .values()
                .map(|group| group.config.url.as_str());
            for url in urls {
                let url = url::Url::parse(url).map_err(io::Error::other)?;
                let ip = match url.host() {
                    Some(url::Host::Ipv4(ip)) => Some(IpAddr::V4(ip)),
                    Some(url::Host::Ipv6(ip)) => Some(IpAddr::V6(ip)),
                    _ => None,
                };
                if let Some(ip) = ip {
                    reject(ranges, ip, "url-test URL")?;
                }
            }
        }
        for config in &self.configs {
            let ResolvedConfig::Server(server) = config;
            rules(ranges, &server.rules)?;
            protocol(ranges, &server.protocol)?;
        }
        for group in &self.dns_groups {
            for ip in group.hosts.addresses() {
                reject(ranges, ip, "static hosts address")?;
            }
            for spec in &group.specs {
                for value in std::iter::once(spec.url.as_str()).chain(spec.bootstrap_url.as_deref())
                {
                    if let Ok(url) = url::Url::parse(value) {
                        let ip = match url.host() {
                            Some(url::Host::Ipv4(ip)) => Some(IpAddr::V4(ip)),
                            Some(url::Host::Ipv6(ip)) => Some(IpAddr::V6(ip)),
                            Some(url::Host::Domain(host)) => host.parse::<IpAddr>().ok(),
                            _ => None,
                        };
                        if let Some(ip) = ip {
                            reject(ranges, ip, "DNS/bootstrap endpoint")?;
                        }
                    }
                }
            }
        }
        self.visit_clients(&mut |client| target(ranges, &client.address, "proxy endpoint"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn validate_yaml(yaml: &str) -> io::Result<ValidatedConfigs> {
        super::super::create_server_configs(serde_yaml::from_str(yaml).map_err(io::Error::other)?)
    }

    #[test]
    fn ntp_rejects_active_and_retained_synthetic_endpoints() {
        for endpoint in [
            "198.18.0.5:123",
            "[::ffff:198.18.0.5]:123",
            "[2001:2::5]:123",
        ] {
            let mut config = serde_json::json!([
                {"global_settings": {"ntp": {"server": endpoint}}},
                {"dns_group": "fake", "dns_servers": "system", "fake_ip": {"ipv6_range": "2001:2::/48"}}
            ]);
            let error = validate_yaml(&config.to_string()).err().unwrap();
            assert!(error.to_string().contains("NTP server"), "{error}");
            config[1]["fake_ip"] = false.into();
            let mut validated = validate_yaml(&config.to_string()).unwrap();
            let ranges = [
                "198.18.0.0/15".parse().unwrap(),
                "2001:2::/48".parse().unwrap(),
            ];
            assert!(
                validated
                    .validate_network_endpoints(&ranges)
                    .unwrap_err()
                    .to_string()
                    .contains("NTP server")
            );
        }
    }

    #[test]
    fn automatic_probe_literals_reject_active_and_retained_custom_fake_ranges() {
        use serde_json::json;

        for url in [
            "http://100.64.0.2/",
            "http://[::ffff:100.64.0.2]/",
            "http://[fd00::2]/",
        ] {
            let mut configs = json!([
                {"dns_group":"fake", "dns_servers":"system", "fake_ip":{"ipv4_range":"100.64.0.0/10", "ipv6_range":"fd00::/64"}},
                {"client_group":"auto", "type":"url-test", "url":url, "client_chains":["direct"]}
            ]);
            let error = validate_yaml(&configs.to_string())
                .err()
                .expect("active probe range must be rejected");
            assert!(error.to_string().contains("url-test URL"), "{error}");
            configs[0]["fake_ip"] = false.into();
            let mut validated = validate_yaml(&configs.to_string()).unwrap();
            let error = validated
                .validate_network_endpoints(&[
                    "100.64.0.0/10".parse().unwrap(),
                    "fd00::/64".parse().unwrap(),
                ])
                .unwrap_err();
            assert!(error.to_string().contains("url-test URL"), "{error}");
            validated
                .validate_network_endpoints(&["192.0.2.0/24".parse().unwrap()])
                .unwrap();
        }
    }

    #[test]
    fn inline_policy_is_opt_in_private_and_defaults_to_system() {
        let configs = validate_yaml("- address: 127.0.0.1:1080\n  protocol: {type: socks}\n  dns: {fake_ip: true}\n- address: 127.0.0.1:1081\n  protocol: {type: socks}\n  dns: {fake_ip: true}\n").unwrap();
        assert_eq!(configs.dns_groups.len(), 2);
        assert_ne!(configs.dns_groups[0].name, configs.dns_groups[1].name);
        assert!(
            configs
                .dns_groups
                .iter()
                .all(|group| group.fake_ip.is_some() && group.specs[0].url == "system")
        );
        let config =
            validate_yaml("- address: 127.0.0.1:1080\n  protocol: {type: socks}\n").unwrap();
        assert!(config.dns_groups.is_empty());
    }

    #[test]
    fn private_identities_remain_group_references_with_url_like_paths_and_names() {
        let mut names = std::collections::HashSet::new();
        for fake_ip in [true, false] {
            for path in [
                "//tmp/shoes.sock",
                "/tmp/region://shoes.sock",
                "/tmp/%2F.sock",
            ] {
                let configs = validate_yaml(&format!(
                    "- path: '{path}'\n  protocol: {{type: http}}\n  dns: {{fake_ip: {fake_ip}}}\n"
                ))
                .unwrap();
                let ResolvedConfig::Server(server) = &configs.configs[0];
                let group = server.dns.as_ref().unwrap().resolved_group().unwrap();
                assert_eq!(group, configs.dns_groups[0].name);
                if fake_ip {
                    assert!(names.insert(group.to_owned()));
                } else {
                    assert!(names.contains(group));
                }
            }
        }
    }

    #[cfg(unix)]
    #[test]
    fn private_socket_identities_preserve_non_utf8_path_bytes() {
        use std::ffi::OsString;
        use std::os::unix::ffi::OsStringExt;

        let mut configs: Vec<crate::config::Config> = serde_yaml::from_str(
            "- path: /tmp/first.sock\n  protocol: {type: http}\n  dns: {fake_ip: true}\n\
             - path: /tmp/second.sock\n  protocol: {type: http}\n  dns: {fake_ip: true}\n",
        )
        .unwrap();
        for (config, byte) in configs.iter_mut().zip([0xfe, 0xff]) {
            let crate::config::Config::Server(server) = config else {
                panic!()
            };
            let mut path = b"/tmp/shoes-".to_vec();
            path.push(byte);
            server.bind_location =
                super::super::BindLocation::Path(OsString::from_vec(path).into());
        }
        let configs = super::super::create_server_configs(configs).unwrap();
        assert_eq!(configs.dns_groups.len(), 2);
        assert_ne!(configs.dns_groups[0].name, configs.dns_groups[1].name);
    }

    #[test]
    fn group_reference_shares_but_override_derives() {
        let configs = validate_yaml("- dns_group: shared\n  dns_servers: system\n  fake_ip: true\n- address: 127.0.0.1:1080\n  protocol: {type: socks}\n  dns: {servers: shared}\n- address: 127.0.0.1:1081\n  protocol: {type: socks}\n  dns: {servers: shared, fake_ip: false}\n").unwrap();
        assert_eq!(configs.dns_groups.len(), 2);
        let ResolvedConfig::Server(first) = &configs.configs[0] else {
            panic!()
        };
        let ResolvedConfig::Server(second) = &configs.configs[1] else {
            panic!()
        };
        assert_eq!(first.dns.as_ref().unwrap().resolved_group(), Some("shared"));
        assert_ne!(
            second.dns.as_ref().unwrap().resolved_group(),
            Some("shared")
        );
        assert!(
            configs
                .dns_groups
                .iter()
                .find(|group| group.name != "shared")
                .unwrap()
                .fake_ip
                .is_none()
        );
    }

    #[test]
    fn fake_literal_overrides_and_upstreams_are_rejected() {
        for dns in [
            "{fake_ip: true, servers: 'udp://198.18.0.1'}",
            "{fake_ip: {max_entries: 0}}",
        ] {
            assert!(
                validate_yaml(&format!(
                    "- address: 127.0.0.1:1080\n  protocol: {{type: socks}}\n  dns: {dns}\n"
                ))
                .is_err()
            );
        }
        for address in ["198.18.0.5:443", "[::ffff:198.18.0.5]:443"] {
            let yaml = format!(
                "- address: 127.0.0.1:1080\n  protocol: {{type: socks}}\n  dns: {{fake_ip: true}}\n  rules:\n    - masks: '0.0.0.0/0'\n      action: allow\n      override_address: '{address}'\n"
            );
            assert!(validate_yaml(&yaml).is_err());
        }
    }

    #[test]
    fn policy_roundtrip_and_unknown_options() {
        for text in [
            "{}",
            "{fake_ip: false}",
            "{fake_ip: true}",
            "{fake_ip: {ipv6_range: '2001:2::/48'}}",
        ] {
            let config: crate::config::DnsConfig = serde_yaml::from_str(text).unwrap();
            let decoded: crate::config::DnsConfig =
                serde_yaml::from_str(&serde_yaml::to_string(&config).unwrap()).unwrap();
            assert_eq!(config.fake_ip, decoded.fake_ip);
        }
        assert!(
            serde_yaml::from_str::<crate::config::DnsConfig>("{fake_ip: {surprise: true}}")
                .is_err()
        );
    }

    #[test]
    fn server_owned_destinations_reject_all_active_fake_ranges() {
        use serde_json::json;
        for address in [
            "198.18.0.5:443",
            "[::ffff:198.18.0.5]:443",
            "[2001:2::5]:443",
        ] {
            let protocols = [
                json!({"type":"forward", "targets":["192.0.2.1:443", address]}),
                json!({"type":"vless", "user_id":"b85798ef-e9dc-46a4-9a87-8da4499d36d0", "fallback":address}),
                json!({"type":"anytls", "users":[{"password":"test"}], "fallback":address}),
                json!({"type":"tls", "reality_targets":{"cover.example":{
                    "private_key":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", "dest":address, "protocol":{"type":"socks"}
                }}}),
                json!({"type":"tls", "shadowtls_targets":{"cover.example":{
                    "password":"test", "handshake":{"address":address}, "protocol":{"type":"socks"}
                }}}),
            ];
            for protocol in protocols {
                for nested in [false, true] {
                    let protocol = if nested {
                        json!({"type":"websocket", "targets":[{"protocol":protocol}]})
                    } else {
                        protocol.clone()
                    };
                    let mut config = json!([
                        {"dns_group":"fake", "dns_servers":"system", "fake_ip":{"ipv6_range":"2001:2::/48"}},
                        {"address":"0.0.0.0:1080", "protocol":protocol, "dns":{"servers":"fake"}},
                    ]);
                    let error = validate_yaml(&config.to_string()).err().unwrap();
                    assert!(
                        error
                            .to_string()
                            .contains("overlaps an active fake IP range"),
                        "{error}"
                    );
                    config[1]["dns"]["fake_ip"] = false.into();
                    assert!(validate_yaml(&config.to_string()).is_err());
                    config[1]["dns"] = json!({"servers":"system"});
                    assert!(validate_yaml(&config.to_string()).is_err());
                    config[1].as_object_mut().unwrap().remove("dns");
                    assert!(validate_yaml(&config.to_string()).is_err());
                    config[0]["fake_ip"] = false.into();
                    validate_yaml(&config.to_string()).unwrap();
                }
            }
        }
    }

    #[test]
    fn rule_overrides_reject_all_active_and_retained_fake_ranges() {
        use serde_json::json;

        for address in [
            "198.18.0.5:443",
            "[::ffff:198.18.0.5]:443",
            "[2001:2::5]:443",
        ] {
            let rules =
                json!([{"masks":"0.0.0.0/0", "action":"allow", "override_address":address}]);
            for inbound in [
                json!({"address":"127.0.0.1:1080", "protocol":{"type":"socks"}, "rules":rules}),
                json!({"address":"127.0.0.1:1080", "protocol":{"type":"websocket", "targets":[{
                    "protocol":{"type":"socks"}, "override_rules":rules
                }]}}),
            ] {
                let mut configs = json!([
                    {"dns_group":"fake", "dns_servers":"system", "fake_ip":{"ipv6_range":"2001:2::/48"}},
                    inbound,
                ]);
                let error = validate_yaml(&configs.to_string()).err().unwrap();
                assert!(error.to_string().contains("rule override"), "{error}");
                configs[0]["fake_ip"] = false.into();
                let mut validated = validate_yaml(&configs.to_string()).unwrap();
                let error = validated
                    .validate_network_endpoints(&[
                        "198.18.0.0/15".parse().unwrap(),
                        "2001:2::/48".parse().unwrap(),
                    ])
                    .unwrap_err();
                assert!(error.to_string().contains("rule override"), "{error}");
            }
        }
    }
}
