//! Fixtures shared by every module's tests.

use crate::diff::Held;
use sliplib_config::awg::{AwgConfig, InterfaceEntry};
use sliplib_config::router::{NodeIdentity, OspfSettings, RouterConfig};
use sliplib_config::v2::network::InterfacePrefix;
use sliplib_secrets::wireguard::fixture_key;

pub fn held<D>(id: &str, value: D) -> Held<D> {
    Held {
        id: id.to_owned(),
        value,
    }
}

pub fn router_config() -> RouterConfig {
    RouterConfig {
        node: NodeIdentity {
            loopback_addresses: sliplib_yaml::from_str(r#"["198.51.100.1/32", "3fff::1/128"]"#)
                .unwrap(),
        },
        bgp_as: 64496.try_into().unwrap(),
        router_loopback_addresses: sliplib_yaml::from_str(r#"["198.51.100.1/32", "3fff::1/128"]"#)
            .unwrap(),
        bgp_peers: vec![],
        ospf_interfaces: vec![],
        direct_interfaces: vec![],
        learn: vec![],
        announce: vec![],
        bfd: None,
        ospf: OspfSettings {
            hello_s: 10,
            dead_s: 40,
            cost: 10,
        },
    }
}

pub fn iface(name: &str, port: u16) -> InterfaceEntry {
    InterfaceEntry {
        name: name.to_string(),
        listen_port: port,
        addresses: vec![],
        private_key: fixture_key("own").into(),
        obfuscation: Default::default(),
        mtu: None,
        fwmark: None,
        peers: vec![],
    }
}

pub fn awg_config(interfaces: Vec<InterfaceEntry>) -> AwgConfig {
    AwgConfig {
        interface_prefix: InterfacePrefix::REFERENCE.to_owned().try_into().unwrap(),
        interfaces,
    }
}
