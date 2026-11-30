use crate::config::create_server_configs;
use serde_json::{Value, json};

use crate::config::ResolvedClientConfig as ClientConfig;

fn selector(members: Value) -> Value {
    let members: Vec<_> = members
        .as_array()
        .unwrap()
        .iter()
        .map(|member| {
            if member.get("chain").is_some() {
                member.clone()
            } else {
                json!({"chain":[member]})
            }
        })
        .collect();
    json!({"client_group":"out", "type":"selector",
        "client_chains":members})
}

fn proxy(name: &str) -> Value {
    json!({"name":name, "address":"192.0.2.10:80", "protocol":{"type":"http"}})
}

fn server(chain: Value) -> Value {
    json!({"address":"127.0.0.1:0", "protocol":{"type":"socks"},
        "rules":[{"mask":"0.0.0.0/0", "action":"allow", "client_chain":chain}]})
}

fn validate(values: Value) -> std::io::Result<crate::config::ValidatedConfigs> {
    create_server_configs(serde_json::from_value(values).unwrap())
}

#[test]
fn selector_routes_do_not_enumerate_pool_products() {
    validate(json!([
        selector(json!([proxy("a"), proxy("b")])),
        server(json!(vec!["out"; 12]))
    ]))
    .unwrap();
}

#[test]
fn physical_hop_limit_accepts_sixty_four_flat_hops_but_not_sixty_five() {
    let hop = json!({"address":"192.0.2.10:80", "protocol":{"type":"http"}});
    validate(json!([server(json!(vec![hop.clone(); 64]))])).unwrap();
    let error = validate(json!([server(json!(vec![hop; 65]))]))
        .err()
        .unwrap()
        .to_string();
    assert!(error.contains("64 hops"), "{error}");
}

#[test]
fn physical_hop_limit_uses_the_longest_alternative_plus_the_suffix() {
    let hop = json!({"address":"192.0.2.10:80", "protocol":{"type":"http"}});
    let group = selector(json!([
        {"name":"short", "chain":vec![hop.clone(); 31]},
        {"name":"long", "chain":vec![hop.clone(); 32]}
    ]));
    for suffix in [32, 33] {
        let mut route = vec![json!("out")];
        route.extend(vec![hop.clone(); suffix]);
        let result = validate(json!([group, server(json!(route))]));
        if suffix == 32 {
            result.unwrap();
        } else {
            let error = result.err().unwrap().to_string();
            assert!(error.contains("64 hops"), "{error}");
        }
    }
}
