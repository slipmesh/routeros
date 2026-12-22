//! Every RouterOS table of a node: read, then planned, then, unless `--check`, written in
//! dependency order.

use crate::config::DesiredState;
use crate::diff::{
    self, DesiredAddressListEntry, DesiredBfdConfiguration, DesiredBgpConnection,
    DesiredBgpInstance, DesiredBridge, DesiredIpAddress, DesiredIpv6Address, DesiredListMember,
    DesiredOspfArea, DesiredOspfInstance, DesiredOspfInterfaceTemplate, DesiredWireguardInterface,
    DesiredWireguardPeer, Held, Plan,
};
use crate::mikrotik::{
    self, Batch, BfdConfigurations, BgpConnections, BgpInstance, BgpNetworks, IpAddresses,
    Ipv6Addresses, Keyed, ListMembers, LoopbackBridge, OspfArea, OspfInstance,
    OspfInterfaceTemplates, Singleton, WireguardInterfaces, WireguardPeers,
};
use sliplib_tool::ssh::Ssh;
use sliplib_tool::{Converged, Planned};

/// `note` is what an update's line ends with.
fn record_changes<D: std::fmt::Debug>(
    report: &mut Converged,
    table: &str,
    plan: &Plan<D>,
    note: impl Fn(&str, &D) -> &'static str,
) {
    report.counts.added += plan.add.len();
    report.counts.updated += plan.update.len();
    for d in &plan.add {
        report.diff_lines.push(format!("+ {table}: {d:?}"));
    }
    for (id, d) in &plan.update {
        let note = note(id, d);
        report
            .diff_lines
            .push(format!("~ {table} ({id}): {d:?}{note}"));
    }
}

/// `current` turns a removed id back into its row for `--diff`.
fn record<D: std::fmt::Debug>(
    report: &mut Converged,
    table: &str,
    current: &[Held<D>],
    plan: &Plan<D>,
    note: impl Fn(&str, &D) -> &'static str,
) {
    record_changes(report, table, plan, note);
    report.counts.removed += plan.remove.len();
    for id in &plan.remove {
        match current.iter().find(|c| &c.id == id) {
            Some(c) => report
                .diff_lines
                .push(format!("- {table} ({id}): {:?}", c.value)),
            None => report.diff_lines.push(format!("- {table} ({id})")),
        }
    }
}

fn only_remove<D: Clone>(plan: &Plan<D>) -> Plan<D> {
    Plan {
        add: vec![],
        update: vec![],
        remove: plan.remove.clone(),
    }
}

fn only_add_update<D: Clone>(plan: &Plan<D>) -> Plan<D> {
    Plan {
        add: plan.add.clone(),
        update: plan.update.clone(),
        remove: vec![],
    }
}

/// Only this tool writes `interface wireguard`, so every interface it holds is ours.
fn our_interfaces(
    asked: &[DesiredWireguardInterface],
    held: &[Held<DesiredWireguardInterface>],
) -> Vec<String> {
    asked
        .iter()
        .map(|interface| &interface.name)
        .chain(held.iter().map(|interface| &interface.value.name))
        .cloned()
        .collect()
}

fn plan_of<T: Keyed>(
    report: &mut Converged,
    current: &[Held<T::Desired>],
    desired: &[T::Desired],
) -> Plan<T::Desired> {
    let plan = T::plan(current, desired);
    record(report, T::NAME, current, &plan, |id, d| {
        T::update_note(current, id, d)
    });
    plan
}

/// What the device holds of every table this tool writes, read before anything is written.
#[derive(Debug, Default)]
pub struct Current {
    pub wireguard_interfaces: Vec<Held<DesiredWireguardInterface>>,
    pub list_members: Vec<Held<DesiredListMember>>,
    pub loopback_bridge: Option<Held<DesiredBridge>>,
    pub ip_addresses: Vec<Held<DesiredIpAddress>>,
    pub ip_v6_addresses: Vec<Held<DesiredIpv6Address>>,
    pub wireguard_peers: Vec<Held<DesiredWireguardPeer>>,
    pub ospf_instance: Option<Held<DesiredOspfInstance>>,
    pub ospf_area: Option<Held<DesiredOspfArea>>,
    pub bfd_configurations: Vec<Held<DesiredBfdConfiguration>>,
    pub ospf_interface_templates: Vec<Held<DesiredOspfInterfaceTemplate>>,
    pub bgp_networks: Vec<Held<DesiredAddressListEntry>>,
    pub bgp_instance: Option<Held<DesiredBgpInstance>>,
    pub bgp_connections: Vec<Held<DesiredBgpConnection>>,
}

/// Rows on an interface the plan removes are read too, and keep their ids once it is gone.
pub fn read(device: &Ssh, desired: &DesiredState) -> anyhow::Result<Current> {
    let wireguard_interfaces = mikrotik::read::<WireguardInterfaces>(device, &[])?;
    let ours = our_interfaces(&desired.wireguard_interfaces, &wireguard_interfaces);
    let mut with_bridge = ours.clone();
    with_bridge.push(desired.loopback_bridge.name.clone());
    Ok(Current {
        list_members: mikrotik::read::<ListMembers>(device, &ours)?,
        loopback_bridge: mikrotik::read_singleton::<LoopbackBridge>(
            device,
            &desired.loopback_bridge.name,
        )?,
        ip_addresses: mikrotik::read::<IpAddresses>(device, &with_bridge)?,
        ip_v6_addresses: mikrotik::read::<Ipv6Addresses>(device, &with_bridge)?,
        wireguard_peers: mikrotik::read::<WireguardPeers>(device, &[])?,
        ospf_instance: mikrotik::read_singleton::<OspfInstance>(
            device,
            &desired.ospf_instance.name,
        )?,
        ospf_area: mikrotik::read_singleton::<OspfArea>(device, &desired.ospf_area.name)?,
        bfd_configurations: mikrotik::read::<BfdConfigurations>(device, &[])?,
        ospf_interface_templates: mikrotik::read::<OspfInterfaceTemplates>(device, &[])?,
        bgp_networks: mikrotik::read::<BgpNetworks>(device, &[])?,
        bgp_instance: mikrotik::read_singleton::<BgpInstance>(device, &desired.bgp_instance.name)?,
        bgp_connections: mikrotik::read::<BgpConnections>(device, &[])?,
        wireguard_interfaces,
    })
}

fn keyed<T: Keyed>(
    report: &mut Converged,
    current: &[Held<T::Desired>],
    desired: &[T::Desired],
) -> Batch {
    let plan = plan_of::<T>(report, current, desired);
    Batch::of::<T>(T::commands(current, &plan))
}

fn singleton<T: Singleton>(
    report: &mut Converged,
    current: Option<&Held<T::Desired>>,
    desired: &T::Desired,
) -> Batch {
    let plan = diff::singleton(current, desired);
    record_changes(report, T::NAME, &plan, |_, _| "");
    Batch::of::<T>(mikrotik::commands::<T>(&plan))
}

/// The batches in the order the device takes them.
pub fn plan(desired: &DesiredState, current: &Current) -> Planned<Vec<Batch>> {
    let mut report = Converged::default();
    let r = &mut report;
    let members = plan_of::<ListMembers>(r, &current.list_members, &desired.list_members);
    let write = vec![
        // Members go before their interface.
        Batch::of::<ListMembers>(ListMembers::commands(
            &current.list_members,
            &only_remove(&members),
        )),
        keyed::<WireguardInterfaces>(
            r,
            &current.wireguard_interfaces,
            &desired.wireguard_interfaces,
        ),
        // The bridge goes before its own address.
        singleton::<LoopbackBridge>(
            r,
            current.loopback_bridge.as_ref(),
            &desired.loopback_bridge,
        ),
        keyed::<IpAddresses>(r, &current.ip_addresses, &desired.ip_addresses),
        keyed::<Ipv6Addresses>(r, &current.ip_v6_addresses, &desired.ip_v6_addresses),
        keyed::<WireguardPeers>(r, &current.wireguard_peers, &desired.wireguard_peers),
        // Members are added after the interfaces exist.
        Batch::of::<ListMembers>(ListMembers::commands(
            &current.list_members,
            &only_add_update(&members),
        )),
        singleton::<OspfInstance>(r, current.ospf_instance.as_ref(), &desired.ospf_instance),
        singleton::<OspfArea>(r, current.ospf_area.as_ref(), &desired.ospf_area),
        // BFD goes before the templates: RouterOS refuses a BFD session no entry covers.
        keyed::<BfdConfigurations>(r, &current.bfd_configurations, &desired.bfd_configurations),
        keyed::<OspfInterfaceTemplates>(
            r,
            &current.ospf_interface_templates,
            &desired.ospf_interface_templates,
        ),
        keyed::<BgpNetworks>(r, &current.bgp_networks, &desired.bgp_networks),
        singleton::<BgpInstance>(r, current.bgp_instance.as_ref(), &desired.bgp_instance),
        keyed::<BgpConnections>(r, &current.bgp_connections, &desired.bgp_connections),
    ];
    Planned {
        converged: report,
        write,
    }
}

pub fn write(device: &Ssh, batches: &[Batch]) -> anyhow::Result<()> {
    batches
        .iter()
        .try_for_each(|batch| mikrotik::send(device, batch))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mikrotik::Table;
    use crate::test_support::held;
    use sliplib_secrets::wireguard::fixture_key;

    fn row(pairs: &[(&str, &str)]) -> mikrotik::Row {
        pairs
            .iter()
            .map(|(key, value)| (key.to_string(), value.to_string()))
            .collect()
    }

    /// Every read comes before any write, so rows on an interface the plan removes are removed
    /// by the ids that read gave, in the order the device takes them.
    #[test]
    fn an_interface_and_what_lies_on_it_are_removed_by_the_ids_read_in_dependency_order() {
        let interface = |name: &str, label: &str| {
            let key = sliplib_secrets::wireguard::PrivateKey::from(fixture_key(label).as_str());
            crate::config::desired_wireguard_interface(name, 51820, &key, None).unwrap()
        };
        let mut new = crate::test_support::iface("mesh-new", 51821);
        new.peers.push(sliplib_config::awg::PeerEntry {
            public_key: fixture_key("peer"),
            name: Some("peer".to_owned()),
            endpoint: None,
            allowed_ips: None,
            persistent_keepalive: None,
        });
        let awg = crate::test_support::awg_config(vec![new]);
        let mut router = crate::test_support::router_config();
        router.ospf_interfaces = sliplib_yaml::from_str(r#"["mesh-*"]"#).unwrap();
        router.bfd = Some(sliplib_config::router::BfdSettings {
            min_rx_ms: 1000.try_into().unwrap(),
            min_tx_ms: 1000.try_into().unwrap(),
            multiplier: 3.try_into().unwrap(),
        });
        router.bgp_peers = vec![sliplib_config::router::BgpPeerEntry {
            name: "node-h".to_owned(),
            address: "3fff::2".parse().unwrap(),
            rr_client: false,
        }];
        let desired = crate::config::desired_state(&awg, &router, &[]).unwrap();
        let current = Current {
            wireguard_interfaces: vec![held("*1", interface("mesh-gone", "gone"))],
            list_members: vec![held(
                "*2",
                crate::diff::DesiredListMember {
                    list: "LAN".to_owned(),
                    interface: "mesh-gone".to_owned(),
                    disabled: false,
                },
            )],
            ip_addresses: vec![held(
                "*3",
                crate::diff::DesiredIpAddress {
                    address: "198.51.100.9/32".to_owned(),
                    interface: "mesh-gone".to_owned(),
                    disabled: false,
                },
            )],
            ..Current::default()
        };
        let planned = plan(&desired, &current);
        let batches: Vec<(&str, Vec<&str>)> = planned
            .write
            .iter()
            .map(|batch| {
                let removed = batch
                    .commands
                    .iter()
                    .filter_map(|c| match c {
                        mikrotik::Command::Remove(id) => Some(id.as_str()),
                        _ => None,
                    })
                    .collect();
                (batch.table, removed)
            })
            .collect();
        assert_eq!(
            batches,
            [
                (ListMembers::NAME, vec!["*2"]),
                (WireguardInterfaces::NAME, vec!["*1"]),
                (LoopbackBridge::NAME, vec![]),
                (IpAddresses::NAME, vec!["*3"]),
                (Ipv6Addresses::NAME, vec![]),
                (WireguardPeers::NAME, vec![]),
                (ListMembers::NAME, vec![]),
                (OspfInstance::NAME, vec![]),
                (OspfArea::NAME, vec![]),
                (BfdConfigurations::NAME, vec![]),
                (OspfInterfaceTemplates::NAME, vec![]),
                (BgpNetworks::NAME, vec![]),
                (BgpInstance::NAME, vec![]),
                (BgpConnections::NAME, vec![]),
            ]
        );
        assert!(
            planned.write.iter().all(|batch| !batch.commands.is_empty()),
            "every batch has something to write"
        );
        assert_eq!(planned.converged.counts.removed, 3);
    }

    #[test]
    fn what_lies_on_an_interface_only_the_device_still_holds_goes_in_one_run() {
        let interface = DesiredWireguardInterface {
            name: "mesh-gone".to_owned(),
            listen_port: 51820,
            public_key_b64: fixture_key("own"),
            private_key: None,
            disabled: false,
            mtu: None,
        };
        let ours = our_interfaces(&[], &[held("*1", interface)]);

        let member = row(&[(".id", "*2"), ("list", "LAN"), ("interface", "mesh-gone")]);
        let members = mikrotik::footprint::<ListMembers>(&[member], &ours).unwrap();
        assert_eq!(crate::diff::list_members(&members, &[]).remove, ["*2"]);

        let address = row(&[
            (".id", "*3"),
            ("address", "198.51.100.9/32"),
            ("interface", "mesh-gone"),
        ]);
        let addresses = mikrotik::footprint::<IpAddresses>(&[address], &ours).unwrap();
        assert_eq!(crate::diff::ip_addresses(&addresses, &[]).remove, ["*3"]);
    }

    #[test]
    fn an_update_that_writes_a_new_key_says_so_without_the_key() {
        let interface = |label: &str, mtu| {
            let key = sliplib_secrets::wireguard::PrivateKey::from(fixture_key(label).as_str());
            crate::config::desired_wireguard_interface("mesh-east", 51820, &key, mtu).unwrap()
        };
        let line = |desired: DesiredWireguardInterface| {
            let mut report = Converged::default();
            let held = [held("*1", interface("old", None))];
            plan_of::<WireguardInterfaces>(&mut report, &held, &[desired]);
            let [line] = &report.diff_lines[..] else {
                panic!("one line: {:?}", report.diff_lines);
            };
            line.clone()
        };
        let rekeyed = line(interface("new", None));
        assert!(rekeyed.ends_with(" (new key)"), "{rekeyed}");
        assert!(!rekeyed.contains(&fixture_key("new")), "{rekeyed}");
        let mtu_only = line(interface("old", Some(1380)));
        assert!(!mtu_only.contains("new key"), "{mtu_only}");
    }

    #[test]
    fn a_plan_is_recorded_as_its_counts_and_one_line_per_row() {
        let ip = |address: &str| crate::diff::DesiredIpAddress {
            address: address.to_owned(),
            interface: "router-lo".to_owned(),
            disabled: false,
        };
        let plan = Plan {
            add: vec![ip("192.0.2.1/32")],
            update: vec![("*2".to_owned(), ip("192.0.2.2/32"))],
            remove: vec!["*3".to_owned(), "*9".to_owned()],
        };
        let mut report = Converged::default();
        record(
            &mut report,
            "ip address",
            &[held("*3", ip("192.0.2.3/32"))],
            &plan,
            |id, d| IpAddresses::update_note(&[], id, d),
        );
        let counts = report.counts;
        assert_eq!((counts.added, counts.updated, counts.removed), (1, 1, 2));
        assert_eq!(
            report.diff_lines,
            [
                r#"+ ip address: DesiredIpAddress { address: "192.0.2.1/32", interface: "router-lo", disabled: false }"#,
                r#"~ ip address (*2): DesiredIpAddress { address: "192.0.2.2/32", interface: "router-lo", disabled: false }"#,
                r#"- ip address (*3): DesiredIpAddress { address: "192.0.2.3/32", interface: "router-lo", disabled: false }"#,
                "- ip address (*9)",
            ]
        );
    }
}
