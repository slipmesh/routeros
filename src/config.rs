//! Pure "compute what this RouterOS device should look like" logic - translates the node's
//! `AwgConfig`/`RouterConfig` into RouterOS's own tables. Touches neither the `slipmesh` reader nor
//! the device: I/O stays in thin shims, the logic that decides anything stays here.

use crate::diff::{
    DesiredAddressListEntry, DesiredBfdConfiguration, DesiredBgpConnection, DesiredBgpInstance,
    DesiredBridge, DesiredIpAddress, DesiredIpv6Address, DesiredListMember, DesiredOspfArea,
    DesiredOspfInstance, DesiredOspfInterfaceTemplate, DesiredWireguardInterface,
    DesiredWireguardPeer,
};
use sliplib_config::Prefix;
use sliplib_config::awg::{AwgConfig, PeerEntry};
use sliplib_config::router::{ROUTER_LOOPBACK, RouterConfig};
use sliplib_mesh::addressing::split_endpoint;
use sliplib_net::{IpNet, Ipv4Net, Ipv6Net};
use sliplib_secrets::wireguard::PrivateKey;
use std::collections::BTreeSet;

pub const LAN_LIST: &str = "LAN";

pub fn desired_wireguard_interface(
    name: &str,
    listen_port: u16,
    private_key: &PrivateKey,
    mtu: Option<u32>,
) -> anyhow::Result<DesiredWireguardInterface> {
    Ok(DesiredWireguardInterface {
        name: name.to_owned(),
        listen_port,
        public_key_b64: private_key
            .public_key()
            .map_err(|e| anyhow::anyhow!("interface {name:?}: private key: {e}"))?,
        private_key: Some(private_key.clone()),
        disabled: false,
        mtu,
    })
}

/// A duration as it is written to the device and as a value read back is compared: `<s>s`, or
/// `<ms>ms` short of a whole second.
pub fn duration(milliseconds: u64) -> String {
    match milliseconds % 1000 {
        0 => format!("{}s", milliseconds / 1000),
        _ => format!("{milliseconds}ms"),
    }
}
pub const OSPF_INSTANCE: &str = "default";
pub const OSPF_AREA: &str = "backbone";
pub const BGP_INSTANCE: &str = "default";
pub const BGP_NETWORKS_LIST: &str = "bgp-networks";
/// RouterOS 7.20+'s explicit AFI selector for a BGP connection - without `ip`, a session negotiates
/// `afi=ipv6` only and a peer expecting an RFC 8950 IPv4-over-IPv6 session drops it.
const BGP_AFI: &str = "ip,ipv6";

/// A link to a `routeros` node is `wireguard`, whose keepalive is one number. `0` is desired as
/// none: the device reads the two back alike.
fn keepalive_seconds(peer: &PeerEntry) -> Option<u16> {
    peer.persistent_keepalive
        .map(|keepalive| keepalive.lo())
        .filter(|&seconds| seconds != 0)
}

#[derive(Debug, Clone, PartialEq)]
pub struct DesiredState {
    pub wireguard_interfaces: Vec<DesiredWireguardInterface>,
    pub ip_addresses: Vec<DesiredIpAddress>,
    pub ip_v6_addresses: Vec<DesiredIpv6Address>,
    pub wireguard_peers: Vec<DesiredWireguardPeer>,
    pub list_members: Vec<DesiredListMember>,
    pub loopback_bridge: DesiredBridge,
    pub ospf_instance: DesiredOspfInstance,
    pub ospf_area: DesiredOspfArea,
    pub ospf_interface_templates: Vec<DesiredOspfInterfaceTemplate>,
    /// Empty unless the mesh asked for BFD. RouterOS forbids any session not covered by an
    /// entry here, so this is what permits the ones `use-bfd` asks OSPF to consult.
    pub bfd_configurations: Vec<DesiredBfdConfiguration>,
    pub bgp_networks: Vec<DesiredAddressListEntry>,
    pub bgp_instance: DesiredBgpInstance,
    pub bgp_connections: Vec<DesiredBgpConnection>,
}

/// Never advertised: none of these is a LAN prefix to hand out via SLAAC RA.
///
/// `auto-link-local=no` on a manual link-local makes it replace the address RouterOS generates for
/// the interface; left at the default `yes`, the generated one comes back next to it on every boot
/// and OSPFv3 may bind to that instead, advertising a next hop the other end of the link does not
/// consider on-link. RouterOS refuses the flag on any other address, so there it stays unset.
fn own_ipv6_address(address: Ipv6Net, interface: &str) -> DesiredIpv6Address {
    DesiredIpv6Address {
        address: address.to_string(),
        interface: interface.to_string(),
        advertise: false,
        auto_link_local: address.addr().is_unicast_link_local().then_some(false),
        disabled: false,
    }
}

/// Each of `addresses` on `interface`, as a row of its family's table.
fn push_addresses(
    addresses: &[Prefix],
    interface: &str,
    ip_addresses: &mut Vec<DesiredIpAddress>,
    ip_v6_addresses: &mut Vec<DesiredIpv6Address>,
) {
    for address in addresses {
        match address.0 {
            IpNet::V6(address) => ip_v6_addresses.push(own_ipv6_address(address, interface)),
            IpNet::V4(address) => ip_addresses.push(DesiredIpAddress {
                address: address.to_string(),
                interface: interface.to_string(),
                disabled: false,
            }),
        }
    }
}

pub fn desired_state(
    awg: &AwgConfig,
    router: &RouterConfig,
    physically_connected: &[(String, Ipv4Net)],
) -> anyhow::Result<DesiredState> {
    let loopbacks = router.node.loopback_addresses;
    let (own_loopback, own_ipv6_loopback) = (loopbacks.ipv4.0.addr(), loopbacks.ipv6.0.addr());

    let mut wireguard_interfaces = Vec::new();
    let mut wireguard_peers = Vec::new();
    let mut list_members = Vec::new();
    let mut ip_addresses = Vec::new();
    let mut ip_v6_addresses = Vec::new();
    push_addresses(
        &router.router_loopback_addresses,
        ROUTER_LOOPBACK,
        &mut ip_addresses,
        &mut ip_v6_addresses,
    );

    for iface in &awg.interfaces {
        wireguard_interfaces.push(desired_wireguard_interface(
            &iface.name,
            iface.listen_port,
            &iface.private_key,
            iface.mtu,
        )?);
        list_members.push(DesiredListMember {
            list: LAN_LIST.to_string(),
            interface: iface.name.clone(),
            disabled: false,
        });
        // `iface.addresses` is applied verbatim rather than left to RouterOS's own link-local
        // generation: with a second mesh interface, generation gives every interface the identical
        // address, and duplicate address detection marks every one past the first `invalid`. With
        // `addressing.tunnel.ipv4` an IPv4 address comes with the link-local, without which
        // masquerade has no source address on a mesh interface.
        push_addresses(
            &iface.addresses,
            &iface.name,
            &mut ip_addresses,
            &mut ip_v6_addresses,
        );

        for peer in &iface.peers {
            let (endpoint_address, endpoint_port, persistent_keepalive) = match &peer.endpoint {
                Some(endpoint) => {
                    let (host, port) = split_endpoint(endpoint)?;
                    let keepalive = keepalive_seconds(peer);
                    (Some(host.to_owned()), Some(port), keepalive)
                }
                // NAT'd peer with no reachable endpoint: no Endpoint/PersistentKeepalive, wait for
                // it to initiate the handshake and roam in.
                None => (None, None, None),
            };
            wireguard_peers.push(DesiredWireguardPeer {
                interface: iface.name.clone(),
                // sliplib names every peer it renders.
                name: peer.name.clone().unwrap_or_default(),
                public_key_b64: peer.public_key.clone(),
                allowed_address: peer
                    .allowed_ips_or_all()
                    .iter()
                    .map(|prefix| prefix.0.to_string())
                    .collect::<Vec<_>>()
                    .join(","),
                endpoint_address,
                endpoint_port,
                persistent_keepalive,
                disabled: false,
            });
        }
    }

    // The loopback is passive - it has no neighbour, so nothing to check the liveness of.
    let mut ospf_interface_templates = vec![DesiredOspfInterfaceTemplate {
        interfaces: ROUTER_LOOPBACK.to_string(),
        area: OSPF_AREA.to_string(),
        type_: None,
        cost: None,
        hello_interval: None,
        dead_interval: None,
        passive: true,
        use_bfd: false,
        disabled: false,
    }];
    let ospf = |name: &&str| router.ospf_interfaces.iter().any(|p| p.matches(name));
    let names = awg.interfaces.iter().map(|iface| iface.name.as_str());
    let matched_mesh: Vec<&str> = names.filter(ospf).collect();
    for name in &matched_mesh {
        ospf_interface_templates.push(DesiredOspfInterfaceTemplate {
            interfaces: (*name).to_string(),
            area: OSPF_AREA.to_string(),
            type_: Some("ptp".to_string()),
            cost: Some(router.ospf.cost),
            hello_interval: Some(duration(u64::from(router.ospf.hello_s) * 1000)),
            dead_interval: Some(duration(u64::from(router.ospf.dead_s) * 1000)),
            passive: false,
            use_bfd: router.bfd.is_some(),
            disabled: false,
        });
    }

    // One entry per mesh interface rather than one listing them all: it mirrors the templates
    // above, and RouterOS evaluates these in order, so overlapping entries would make which one
    // applies depend on their arrangement.
    let bfd_configurations: Vec<DesiredBfdConfiguration> = match &router.bfd {
        Some(bfd) => matched_mesh
            .iter()
            .map(|name| DesiredBfdConfiguration {
                interfaces: (*name).to_string(),
                min_rx: duration(u64::from(bfd.min_rx_ms.get())),
                min_tx: duration(u64::from(bfd.min_tx_ms.get())),
                multiplier: u16::from(bfd.multiplier.get()),
            })
            .collect(),
        None => Vec::new(),
    };

    // Announce set: physically-connected prefixes on an interface matching `direct_interfaces`,
    // physically-connected prefixes falling inside a `learn` range, and literal `announce` entries
    // - the node's three announcement sources. Own loopback /32 is always announced on top,
    // independent of these fields - every mesh node's own loopback must stay reachable via RFC 8950
    // regardless of what it declares as "directly connected".
    let mut bgp_network_addrs: BTreeSet<Ipv4Net> = BTreeSet::new();
    for (iface, prefix) in physically_connected {
        let direct = router
            .direct_interfaces
            .iter()
            .any(|pattern| pattern.matches(iface));
        let learned = router.learn.iter().any(|range| range.0.contains(prefix));
        if direct || learned {
            bgp_network_addrs.insert(*prefix);
        }
    }
    for entry in &router.announce {
        bgp_network_addrs.insert(entry.net.0);
    }
    bgp_network_addrs.insert(own_loopback.into());
    // RouterOS's `ip firewall address-list` echoes a host-only entry back without its `/32`
    // suffix (a written "198.51.100.1/32" reads back as "198.51.100.1") - strip it
    // here so a /32 entry compares like with like instead of the diff perpetually
    // re-adding/removing the exact same entry.
    let bgp_networks = bgp_network_addrs
        .into_iter()
        .map(|prefix| prefix.to_string())
        .map(|address| DesiredAddressListEntry {
            list: BGP_NETWORKS_LIST.to_string(),
            address: address
                .strip_suffix("/32")
                .map(str::to_string)
                .unwrap_or(address),
            disabled: false,
        })
        .collect();

    let mut bgp_connections = Vec::new();
    for peer in &router.bgp_peers {
        let remote_address = peer.address;
        bgp_connections.push(DesiredBgpConnection {
            name: format!("bgp-{}", peer.name),
            instance: BGP_INSTANCE.to_string(),
            local_address: own_ipv6_loopback,
            local_role: if peer.rr_client { "ibgp-rr" } else { "ibgp" }.to_string(),
            remote_address,
            multihop: true,
            afi: BGP_AFI.to_string(),
            output_network: BGP_NETWORKS_LIST.to_string(),
            disabled: false,
        });
    }

    Ok(DesiredState {
        wireguard_interfaces,
        ip_addresses,
        ip_v6_addresses,
        wireguard_peers,
        list_members,
        loopback_bridge: DesiredBridge {
            name: ROUTER_LOOPBACK.to_string(),
            disabled: false,
        },
        ospf_instance: DesiredOspfInstance {
            name: OSPF_INSTANCE.to_string(),
            version: 3,
            router_id: own_loopback,
            redistribute_connected: true,
            disabled: false,
        },
        ospf_area: DesiredOspfArea {
            name: OSPF_AREA.to_string(),
            area_id: "0.0.0.0".to_string(),
            instance: OSPF_INSTANCE.to_string(),
            disabled: false,
        },
        ospf_interface_templates,
        bfd_configurations,
        bgp_networks,
        bgp_instance: DesiredBgpInstance {
            name: BGP_INSTANCE.to_string(),
            as_number: router.bgp_as.get(),
            router_id: own_loopback,
            routing_table: "main".to_string(),
            disabled: false,
        },
        bgp_connections,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use sliplib_config::awg::{InterfaceEntry, PeerEntry};
    use sliplib_config::router::{BgpPeerEntry, NodeIdentity, OspfSettings};
    use sliplib_config::v2::network::InterfacePrefix;
    use sliplib_secrets::wireguard::fixture_key;
    use std::net::{Ipv4Addr, Ipv6Addr};

    fn connected(list: &[(&str, &str)]) -> Vec<(String, Ipv4Net)> {
        list.iter()
            .map(|(iface, prefix)| ((*iface).to_owned(), prefix.parse().unwrap()))
            .collect()
    }

    fn router_config() -> RouterConfig {
        RouterConfig {
            node: NodeIdentity {
                loopback_addresses: sliplib_yaml::from_str(r#"["198.51.100.1/32", "3fff::1/128"]"#)
                    .unwrap(),
            },
            bgp_as: 64496.try_into().unwrap(),
            router_loopback_addresses: sliplib_yaml::from_str(
                r#"["198.51.100.1/32", "3fff::1/128"]"#,
            )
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

    fn iface(name: &str, port: u16) -> InterfaceEntry {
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

    fn awg_config(interfaces: Vec<InterfaceEntry>) -> AwgConfig {
        AwgConfig {
            interface_prefix: InterfacePrefix::REFERENCE.to_owned().try_into().unwrap(),
            interfaces,
        }
    }

    fn peer(key_label: &str, endpoint: Option<&str>) -> PeerEntry {
        PeerEntry {
            public_key: fixture_key(key_label),
            name: Some(key_label.to_owned()),
            endpoint: endpoint.map(str::to_string),
            allowed_ips: None,
            persistent_keepalive: None,
        }
    }

    /// Both halves are asserted together because either alone does nothing: RouterOS forbids a
    /// session with no `/routing/bfd/configuration` entry covering it, and an entry nothing
    /// consults is never used. The loopback is excluded on purpose - it has no neighbour.
    #[test]
    fn bfd_configures_and_requests_only_the_mesh_interfaces_and_only_when_asked() {
        let awg = awg_config(vec![iface("mesh-2", 51820)]);
        let mut router = router_config();
        router.ospf_interfaces = sliplib_yaml::from_str(r#"["mesh-*"]"#).unwrap();

        router.bfd = Some(sliplib_config::router::BfdSettings {
            min_rx_ms: 1000.try_into().unwrap(),
            min_tx_ms: 1500.try_into().unwrap(),
            multiplier: 5.try_into().unwrap(),
        });
        let on = desired_state(&awg, &router, &[]).unwrap();
        assert_eq!(on.bfd_configurations.len(), 1);
        assert_eq!(on.bfd_configurations[0].interfaces, "mesh-2");
        // As the device's `00:00:01` and `00:00:01.500` read back.
        assert_eq!(on.bfd_configurations[0].min_rx, "1s");
        assert_eq!(on.bfd_configurations[0].min_tx, "1500ms");
        assert_eq!(on.bfd_configurations[0].multiplier, 5);
        for t in &on.ospf_interface_templates {
            assert_eq!(
                t.use_bfd,
                t.interfaces != ROUTER_LOOPBACK,
                "{}",
                t.interfaces
            );
        }

        router.bfd = None;
        let off = desired_state(&awg, &router, &[]).unwrap();
        assert!(off.bfd_configurations.is_empty());
        assert!(off.ospf_interface_templates.iter().all(|t| !t.use_bfd));
    }

    #[test]
    fn an_interface_gets_one_ospf_template_however_many_patterns_take_it_and_none_if_none_does() {
        let awg = awg_config(vec![iface("mesh-2", 51820), iface("wg-3", 51821)]);
        let mut router = router_config();
        router.ospf_interfaces = sliplib_yaml::from_str(r#"["mesh-*", "mesh-2"]"#).unwrap();
        let state = desired_state(&awg, &router, &[]).unwrap();
        let templates: Vec<&str> = state
            .ospf_interface_templates
            .iter()
            .map(|t| t.interfaces.as_str())
            .collect();
        assert_eq!(templates, [ROUTER_LOOPBACK, "mesh-2"]);
    }

    #[test]
    fn always_includes_the_loopback_addresses_and_singletons() {
        let state = desired_state(&awg_config(vec![]), &router_config(), &[]).unwrap();
        assert_eq!(state.ip_addresses.len(), 1);
        assert_eq!(state.ip_addresses[0].address, "198.51.100.1/32");
        assert_eq!(state.ip_addresses[0].interface, ROUTER_LOOPBACK);
        assert_eq!(state.ip_v6_addresses.len(), 1);
        assert_eq!(state.ip_v6_addresses[0].address, "3fff::1/128");
        assert!(!state.ip_v6_addresses[0].advertise);
        assert_eq!(state.loopback_bridge.name, ROUTER_LOOPBACK);
        assert_eq!(state.ospf_instance.version, 3);
        assert_eq!(
            state.ospf_instance.router_id,
            Ipv4Addr::new(198, 51, 100, 1)
        );
        assert_eq!(state.bgp_instance.as_number, 64496);
        assert_eq!(state.ospf_interface_templates.len(), 1);
        assert!(state.ospf_interface_templates[0].passive);
        assert_eq!(state.bgp_networks.len(), 1);
        assert_eq!(state.bgp_networks[0].address, "198.51.100.1");
    }

    #[test]
    fn a_wireguard_interface_takes_the_mtu_its_awg_interface_has() {
        let mut with_mtu = iface("mesh-2", 51820);
        with_mtu.mtu = Some(1440);
        let awg = awg_config(vec![with_mtu, iface("mesh-3", 51821)]);
        let state = desired_state(&awg, &router_config(), &[]).unwrap();
        let mtus: Vec<_> = state.wireguard_interfaces.iter().map(|i| i.mtu).collect();
        assert_eq!(mtus, [Some(1440), None]);
    }

    #[test]
    fn a_mesh_interface_takes_hello_dead_and_cost_from_the_router_config() {
        let awg = awg_config(vec![iface("mesh-2", 51820)]);
        let mut router = router_config();
        router.ospf_interfaces = sliplib_yaml::from_str(r#"["mesh-*"]"#).unwrap();
        router.ospf = OspfSettings {
            hello_s: 7,
            dead_s: 28,
            cost: 30,
        };
        let state = desired_state(&awg, &router, &[]).unwrap();
        let mesh = state
            .ospf_interface_templates
            .iter()
            .find(|t| t.interfaces == "mesh-2")
            .unwrap();
        assert_eq!(
            (
                mesh.hello_interval.as_deref(),
                mesh.dead_interval.as_deref(),
                mesh.cost
            ),
            (Some("7s"), Some("28s"), Some(30))
        );
    }

    #[test]
    fn wireguard_interface_and_peer_with_an_endpoint() {
        let mut i = iface("mesh-2", 51820);
        i.peers
            .push(peer("east-pub", Some("east.example.com:51820")));
        let awg = awg_config(vec![i]);
        let mut router = router_config();
        router.ospf_interfaces = sliplib_yaml::from_str(r#"["mesh-*"]"#).unwrap();
        let state = desired_state(&awg, &router, &[]).unwrap();

        assert_eq!(state.wireguard_interfaces.len(), 1);
        assert_eq!(state.wireguard_interfaces[0].name, "mesh-2");
        assert_eq!(state.wireguard_interfaces[0].listen_port, 51820);
        assert_eq!(
            state.wireguard_interfaces[0].private_key,
            Some(fixture_key("own").into())
        );

        assert_eq!(state.wireguard_peers.len(), 1);
        let p = &state.wireguard_peers[0];
        assert_eq!(p.public_key_b64, fixture_key("east-pub"));
        assert_eq!(p.name, "east-pub");
        assert_eq!(p.endpoint_address, Some("east.example.com".to_string()));
        assert_eq!(p.endpoint_port, Some(51820));
        assert_eq!(p.allowed_address, "0.0.0.0/0,::/0");

        assert!(
            state
                .list_members
                .iter()
                .any(|m| m.interface == "mesh-2" && m.list == "LAN")
        );
        assert_eq!(state.ospf_interface_templates.len(), 2);
        assert!(
            state
                .ospf_interface_templates
                .iter()
                .any(|t| t.interfaces == "mesh-2" && t.type_.as_deref() == Some("ptp"))
        );
    }

    #[test]
    fn router_lo_gets_the_addresses_the_router_config_lists() {
        let mut mesh = iface("mesh-2", 51820);
        mesh.addresses = sliplib_yaml::from_str(r#"["fe80::c612:ff/64"]"#).unwrap();
        let mut router = router_config();
        router.router_loopback_addresses =
            sliplib_yaml::from_str(r#"["198.51.100.1/32", "3fff::1/128", "fe80::1/64"]"#).unwrap();
        let state = desired_state(&awg_config(vec![mesh]), &router, &[]).unwrap();
        let v4: Vec<&str> = state
            .ip_addresses
            .iter()
            .filter(|a| a.interface == ROUTER_LOOPBACK)
            .map(|a| a.address.as_str())
            .collect();
        let v6: Vec<&str> = state
            .ip_v6_addresses
            .iter()
            .filter(|a| a.interface == ROUTER_LOOPBACK)
            .map(|a| a.address.as_str())
            .collect();
        assert_eq!(v4, ["198.51.100.1/32"]);
        assert_eq!(v6, ["3fff::1/128", "fe80::1/64"]);
    }

    #[test]
    fn mesh_interface_addresses_are_applied_as_the_awg_config_gives_them() {
        let mut i1 = iface("mesh-2", 51820);
        i1.addresses = sliplib_yaml::from_str(r#"["fe80::c612:ff/64"]"#).unwrap();
        let mut i2 = iface("mesh-3", 51821);
        i2.addresses = sliplib_yaml::from_str(r#"["fe80::c612:ff/64"]"#).unwrap(); // same literal, different interface
        let awg = awg_config(vec![i1, i2]);
        let state = desired_state(&awg, &router_config(), &[]).unwrap();

        // The loopback's /128, plus one entry per mesh interface: the identical literal is applied
        // to both.
        assert_eq!(state.ip_v6_addresses.len(), 3);
        assert!(
            state.ip_v6_addresses.iter().any(|a| a.interface == "mesh-2"
                && a.address == "fe80::c612:ff/64"
                && !a.advertise)
        );
        assert!(
            state.ip_v6_addresses.iter().any(|a| a.interface == "mesh-3"
                && a.address == "fe80::c612:ff/64"
                && !a.advertise)
        );
    }

    /// With `auto-link-local=yes` RouterOS keeps generating its own link-local next to ours after
    /// every boot, and OSPFv3 on the mesh can bind to that one instead. RouterOS refuses the flag
    /// on any other address ("selected address is not link local"), so the loopback ULA leaves it
    /// unset.
    #[test]
    fn link_locals_replace_the_generated_one_and_the_ula_leaves_the_flag_unset() {
        let mut i = iface("mesh-2", 51820);
        i.addresses = sliplib_yaml::from_str(r#"["fe80::c612:ff/64"]"#).unwrap();
        let awg = awg_config(vec![i]);
        let state = desired_state(&awg, &router_config(), &[]).unwrap();

        assert_eq!(state.ip_v6_addresses.len(), 2);
        for a in &state.ip_v6_addresses {
            let expected = a.address.starts_with("fe80:").then_some(false);
            assert_eq!(
                a.auto_link_local, expected,
                "{} on {}",
                a.address, a.interface
            );
        }
    }

    #[test]
    fn mesh_interface_ipv4_tunnel_address_becomes_a_desired_ip_address() {
        let mut i = iface("mesh-2", 51820);
        i.addresses =
            sliplib_yaml::from_str(r#"["fe80::c612:ff/64", "198.51.100.255/32"]"#).unwrap();
        let awg = awg_config(vec![i]);
        let state = desired_state(&awg, &router_config(), &[]).unwrap();

        // Loopback bridge's own /32 plus the mesh interface's tunnel v4 address.
        assert_eq!(state.ip_addresses.len(), 2);
        assert!(
            state
                .ip_addresses
                .iter()
                .any(|a| a.interface == "mesh-2" && a.address == "198.51.100.255/32")
        );
        // The loopback's /128 and the mesh interface's link-local.
        assert_eq!(state.ip_v6_addresses.len(), 2);
    }

    #[test]
    fn a_dialed_peer_takes_the_keepalive_its_entry_sets_and_none_for_zero_or_unset() {
        for (entry, desired) in [(Some(10), Some(10)), (Some(0), None), (None, None)] {
            let mut i = iface("mesh-2", 51820);
            i.peers.push(PeerEntry {
                persistent_keepalive: entry.map(Into::into),
                ..peer("east-pub", Some("192.0.2.2:51820"))
            });
            let awg = awg_config(vec![i]);
            let state = desired_state(&awg, &router_config(), &[]).unwrap();
            assert_eq!(state.wireguard_peers[0].persistent_keepalive, desired);
        }
    }

    #[test]
    fn nat_peer_with_no_endpoint_gets_no_endpoint_or_keepalive() {
        let mut i = iface("mesh-3", 51821);
        i.peers.push(PeerEntry {
            allowed_ips: sliplib_yaml::from_str(r#"["198.51.100.0/24", "2001:db8::/32"]"#).unwrap(),
            ..peer("west-pub", None)
        });
        let awg = awg_config(vec![i]);
        let state = desired_state(&awg, &router_config(), &[]).unwrap();

        assert_eq!(state.wireguard_peers.len(), 1);
        assert_eq!(state.wireguard_peers[0].endpoint_address, None);
        assert_eq!(state.wireguard_peers[0].endpoint_port, None);
        assert_eq!(state.wireguard_peers[0].persistent_keepalive, None);
        assert_eq!(
            state.wireguard_peers[0].allowed_address,
            "198.51.100.0/24,2001:db8::/32"
        );
    }

    #[test]
    fn an_ipv6_endpoint_is_written_without_its_brackets() {
        let mut i = iface("mesh-2", 51820);
        i.peers.push(peer("east-pub", Some("[2001:db8::1]:51820")));
        let state = desired_state(&awg_config(vec![i]), &router_config(), &[]).unwrap();
        let p = &state.wireguard_peers[0];
        assert_eq!(
            (p.endpoint_address.as_deref(), p.endpoint_port),
            (Some("2001:db8::1"), Some(51820))
        );
    }

    #[test]
    fn malformed_endpoint_is_an_error() {
        let mut i = iface("mesh-2", 51820);
        i.peers.push(peer("east-pub", Some("no-port-here")));
        let awg = awg_config(vec![i]);
        assert!(desired_state(&awg, &router_config(), &[]).is_err());
    }

    #[test]
    fn direct_interfaces_glob_selects_which_physically_connected_prefixes_are_announced() {
        let mut router = router_config();
        router.direct_interfaces = sliplib_yaml::from_str(r#"["ether*"]"#).unwrap();
        let physically_connected =
            connected(&[("ether1", "203.0.113.0/27"), ("wan0", "192.0.2.0/24")]);
        let state = desired_state(&awg_config(vec![]), &router, &physically_connected).unwrap();
        assert!(
            state
                .bgp_networks
                .iter()
                .any(|n| n.address == "203.0.113.0/27")
        );
        assert!(
            !state
                .bgp_networks
                .iter()
                .any(|n| n.address == "192.0.2.0/24")
        );
    }

    #[test]
    fn a_learn_range_selects_only_prefixes_inside_it() {
        let mut router = router_config();
        router.learn = sliplib_yaml::from_str(r#"["203.0.113.5/26", "203.0.113.96/28"]"#).unwrap();
        let physically_connected = connected(&[
            ("cni0", "203.0.113.32/27"),
            ("cni1", "203.0.113.64/27"),
            ("cni2", "203.0.113.96/27"),
        ]);
        let state = desired_state(&awg_config(vec![]), &router, &physically_connected).unwrap();
        let announced_prefixes: Vec<&str> = state
            .bgp_networks
            .iter()
            .map(|n| n.address.as_str())
            .filter(|address| address.contains('/'))
            .collect();
        assert_eq!(announced_prefixes, ["203.0.113.32/27"]);
    }

    #[test]
    fn announce_entries_are_always_included_regardless_of_live_state() {
        let mut router = router_config();
        router.announce.push(sliplib_config::router::AnnounceEntry {
            net: sliplib_yaml::from_str(r#""203.0.113.192/26""#).unwrap(),
        });
        let state = desired_state(&awg_config(vec![]), &router, &[]).unwrap();
        assert!(
            state
                .bgp_networks
                .iter()
                .any(|n| n.address == "203.0.113.192/26")
        );
    }

    #[test]
    fn bgp_connections_map_one_to_one_from_bgp_peers_over_ipv6_loopbacks() {
        let mut router = router_config();
        router.bgp_peers = vec![
            BgpPeerEntry {
                name: "node-h".to_string(),
                address: "3fff::2".parse().unwrap(),
                rr_client: false,
            },
            BgpPeerEntry {
                name: "node-d".to_string(),
                address: "3fff::3".parse().unwrap(),
                rr_client: false,
            },
        ];
        let state = desired_state(&awg_config(vec![]), &router, &[]).unwrap();
        assert_eq!(state.bgp_connections.len(), 2);
        let east = state
            .bgp_connections
            .iter()
            .find(|c| c.name == "bgp-node-h")
            .unwrap();
        assert_eq!(east.remote_address, "3fff::2".parse::<Ipv6Addr>().unwrap());
        assert_eq!(east.local_address, "3fff::1".parse::<Ipv6Addr>().unwrap());
        assert!(east.multihop);
        assert_eq!(east.afi, "ip,ipv6");
    }

    #[test]
    fn only_a_peer_that_is_this_devices_client_gets_the_reflector_role() {
        let mut router = router_config();
        router.bgp_peers = [("node-a", "3fff::2", true), ("node-b", "3fff::3", false)]
            .map(|(name, address, rr_client)| BgpPeerEntry {
                name: name.to_string(),
                address: address.parse().unwrap(),
                rr_client,
            })
            .into();
        let state = desired_state(&awg_config(vec![]), &router, &[]).unwrap();
        let roles: Vec<_> = state
            .bgp_connections
            .iter()
            .map(|c| (c.name.as_str(), c.local_role.as_str()))
            .collect();
        assert_eq!(roles, [("bgp-node-a", "ibgp-rr"), ("bgp-node-b", "ibgp")]);
    }
}
