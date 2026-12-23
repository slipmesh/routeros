//! The RouterOS device shim: reading a table as JSON and writing its commands as console lines.

use crate::diff::{
    self, DesiredAddressListEntry, DesiredBfdConfiguration, DesiredBgpConnection,
    DesiredBgpInstance, DesiredBridge, DesiredIpAddress, DesiredIpv6Address, DesiredListMember,
    DesiredOspfArea, DesiredOspfInstance, DesiredOspfInterfaceTemplate, DesiredWireguardInterface,
    DesiredWireguardPeer, Held, Plan,
};
use anyhow::Context;
use serde_json::{Map, Value};
use sliplib_config::router::ROUTER_LOOPBACK;
use sliplib_net::Ipv4Net;
use sliplib_tool::ssh::Ssh;
use std::collections::HashMap;
use std::fmt::Debug;
use std::net::{Ipv4Addr, Ipv6Addr};

pub(crate) type Row = HashMap<String, String>;

/// A value of `None` is a flag, written without one.
pub(crate) type Attributes = Vec<(&'static str, Option<String>)>;

fn get<'a>(row: &'a Row, key: &str) -> Option<&'a str> {
    row.get(key).map(String::as_str)
}

fn get_required<'a>(row: &'a Row, key: &str, id: &str) -> anyhow::Result<&'a str> {
    get(row, key).ok_or_else(|| anyhow::anyhow!("row {id:?} is missing required field {key:?}"))
}

fn get_id(row: &Row) -> anyhow::Result<String> {
    get(row, ".id")
        .map(str::to_string)
        .ok_or_else(|| anyhow::anyhow!("row is missing its own .id"))
}

fn get_bool_flag(row: &Row, key: &str) -> bool {
    get(row, key) == Some("true")
}

fn get_opt_u16(row: &Row, key: &str) -> anyhow::Result<Option<u16>> {
    get(row, key)
        .map(|v| {
            v.parse::<u16>()
                .map_err(|e| anyhow::anyhow!("field {key:?} = {v:?} is not a u16: {e}"))
        })
        .transpose()
}

/// A duration as `print_command` reads it: `[<w>w][<d>d]HH:MM:SS[.mmm]`.
fn milliseconds(text: &str) -> anyhow::Result<u64> {
    let malformed = || anyhow::anyhow!("{text:?} is not a RouterOS duration");
    let number = |digits: &str| digits.parse::<u64>().map_err(|_| malformed());
    let (weeks, rest) = text.split_once('w').unwrap_or(("0", text));
    let (days, clock) = rest.split_once('d').unwrap_or(("0", rest));
    let (clock, fraction) = clock.split_once('.').unwrap_or((clock, "0"));
    let [hours, minutes, seconds] = clock.split(':').collect::<Vec<_>>()[..] else {
        return Err(malformed());
    };
    let days = number(weeks)? * 7 + number(days)?;
    let seconds = ((days * 24 + number(hours)?) * 60 + number(minutes)?) * 60 + number(seconds)?;
    let millis = number(format!("{fraction:0<3}").get(..3).ok_or_else(malformed)?)?;
    Ok(seconds * 1000 + millis)
}

fn get_opt_duration(row: &Row, key: &str) -> anyhow::Result<Option<String>> {
    get(row, key)
        .map(|v| milliseconds(v).map(crate::config::duration))
        .transpose()
        .with_context(|| format!("field {key:?}"))
}

fn get_opt_keepalive_seconds(row: &Row, key: &str) -> anyhow::Result<Option<u16>> {
    get(row, key)
        .map(|v| {
            let seconds = milliseconds(v)? / 1000;
            u16::try_from(seconds).map_err(|e| anyhow::anyhow!("{seconds} s: {e}"))
        })
        .transpose()
        .with_context(|| format!("field {key:?}"))
}

fn yes_no(on: bool) -> Option<String> {
    Some(if on { "yes" } else { "no" }.to_owned())
}

/// A list as its items joined by `,`, the way it is written. An empty value is no field, as the
/// diff wants an unset one: a peer without an endpoint reads back `"endpoint-address":""`.
fn text(value: Value) -> Option<String> {
    let text = match value {
        Value::Null => return None,
        Value::String(text) => text,
        Value::Array(items) => items
            .into_iter()
            .filter_map(text)
            .collect::<Vec<_>>()
            .join(","),
        other => other.to_string(),
    };
    (!text.is_empty()).then_some(text)
}

fn rows(printed: &str) -> anyhow::Result<Vec<Row>> {
    let table: Vec<Map<String, Value>> = serde_json::from_str(printed).map_err(|e| {
        // A row may hold a private key; a message from the console holds no `{`.
        if printed.contains('{') {
            anyhow::anyhow!("the device printed a table this tool cannot read: {e}")
        } else {
            anyhow::anyhow!("the device printed no table: {}", printed.trim())
        }
    })?;
    Ok(table
        .into_iter()
        .map(|row| {
            row.into_iter()
                .filter_map(|(key, value)| Some((key, text(value)?)))
                .collect()
        })
        .collect())
}

/// `:serialize` would drop a duration's milliseconds, which `:tostr` keeps, and would read a
/// string of digits as a number without `json.no-string-conversion`.
fn print_command(path: &str) -> String {
    format!(
        ":local rows ({{}}); \
         :foreach row in=[{path}/print detail as-value] do={{ \
         :local r ({{}}); \
         :foreach k,v in=$row do={{ \
         :if ([:typeof $v] = \"time\") do={{ :set ($r->$k) [:tostr $v] }} else={{ :set ($r->$k) $v }} \
         }}; \
         :set ($rows->[:len $rows]) $r \
         }}; \
         :put [:serialize to=json options=json.no-string-conversion $rows]"
    )
}

fn print<T: Table>(device: &Ssh) -> anyhow::Result<Vec<Row>> {
    let printed = device
        .run(Some(&print_command(T::PATH)), "")
        .context(T::NAME)?;
    rows(&printed).context(T::NAME)
}

pub(crate) trait Table {
    type Desired: Clone + Debug;
    const PATH: &'static str;
    const NAME: &'static str;
    fn add_attributes(desired: &Self::Desired) -> Attributes;
    fn set_attributes(desired: &Self::Desired) -> Attributes {
        Self::add_attributes(desired)
    }
}

pub(crate) trait Keyed: Table + Sized {
    /// `id` is the row's, for an error to name.
    fn parse(row: &Row, id: &str) -> anyhow::Result<Self::Desired>;
    fn is_ours(held: &Self::Desired, ours: &[String]) -> bool;
    fn plan(current: &[Held<Self::Desired>], desired: &[Self::Desired]) -> Plan<Self::Desired>;
    fn commands(_current: &[Held<Self::Desired>], plan: &Plan<Self::Desired>) -> Vec<Command> {
        commands::<Self>(plan)
    }
    /// What `--diff` adds to the line of an update, besides the row.
    fn update_note(
        _current: &[Held<Self::Desired>],
        _id: &str,
        _d: &Self::Desired,
    ) -> &'static str {
        ""
    }
}

pub(crate) trait Singleton: Table<Desired: PartialEq> {
    fn parse(row: &Row) -> Self::Desired;
}

pub(crate) enum Command {
    Remove(String),
    Add(Attributes),
    Set(String, Attributes),
    Unset(String, &'static str),
}

impl Command {
    fn line(&self, path: &str) -> String {
        match self {
            Self::Remove(id) => format!("{path}/remove numbers={}", quoted(id)),
            Self::Add(attributes) => format!("{path}/add{}", written(attributes)),
            Self::Set(id, attributes) => {
                format!("{path}/set numbers={}{}", quoted(id), written(attributes))
            }
            Self::Unset(id, property) => format!(
                "{path}/unset numbers={} value-name={}",
                quoted(id),
                quoted(property)
            ),
        }
    }
}

fn written(attributes: &Attributes) -> String {
    attributes
        .iter()
        .map(|(key, value)| match value {
            Some(value) => format!(" {key}={}", quoted(value)),
            None => format!(" {key}"),
        })
        .collect()
}

/// A RouterOS string literal: `$` would substitute a variable, a control character end the line.
fn quoted(value: &str) -> String {
    let mut literal = String::from('"');
    for c in value.chars() {
        match c {
            '\\' | '"' | '$' | '?' => {
                literal.push('\\');
                literal.push(c);
            }
            c if c.is_ascii_control() => literal.push_str(&format!("\\{:02X}", u32::from(c))),
            c => literal.push(c),
        }
    }
    literal.push('"');
    literal
}

/// One line in braces: RouterOS runs each line of its input whatever the one before did, but stops
/// a block at its first refused command and exits non-zero.
fn script(lines: &[String]) -> String {
    format!("{{ {} }}\n", lines.join("; "))
}

/// Removals first: RouterOS refuses a renamed interface's port ("Listen port already used")
/// and a re-prefixed address ("failure: already have such address") while the old row is there.
pub(crate) fn commands<T: Table>(plan: &Plan<T::Desired>) -> Vec<Command> {
    let removals = plan.remove.iter().map(|id| Command::Remove(id.clone()));
    let adds = plan.add.iter().map(|d| Command::Add(T::add_attributes(d)));
    let updates = plan
        .update
        .iter()
        .map(|(id, d)| Command::Set(id.clone(), T::set_attributes(d)));
    removals.chain(adds).chain(updates).collect()
}

/// The commands of one table, as one write sends them.
pub(crate) struct Batch {
    pub table: &'static str,
    path: &'static str,
    pub commands: Vec<Command>,
}

impl Batch {
    pub fn of<T: Table>(commands: Vec<Command>) -> Self {
        Self {
            table: T::NAME,
            path: T::PATH,
            commands,
        }
    }
}

pub(crate) fn send(device: &Ssh, batch: &Batch) -> anyhow::Result<()> {
    if batch.commands.is_empty() {
        return Ok(());
    }
    let lines: Vec<String> = batch.commands.iter().map(|c| c.line(batch.path)).collect();
    // Without a command the device runs its input, which keeps a private key off the command line.
    // Before 7.21 it never ends the session at the end of that input.
    device.run(None, &script(&lines)).context(batch.table)?;
    Ok(())
}

pub fn read<T: Keyed>(device: &Ssh, ours: &[String]) -> anyhow::Result<Vec<Held<T::Desired>>> {
    footprint::<T>(&print::<T>(device)?, ours)
}

fn parse_held<T: Keyed>(row: &Row) -> anyhow::Result<Held<T::Desired>> {
    let id = get_id(row)?;
    let value = T::parse(row, &id)?;
    Ok(Held { id, value })
}

/// A row that does not parse is kept, to be refused.
/// A dynamic row is the device's own: it cannot be removed and goes with its interface.
pub(crate) fn footprint<T: Keyed>(
    rows: &[Row],
    ours: &[String],
) -> anyhow::Result<Vec<Held<T::Desired>>> {
    rows.iter()
        .filter(|row| !get_bool_flag(row, "dynamic"))
        .map(|row| parse_held::<T>(row).context(T::NAME))
        .filter(|row| {
            row.as_ref()
                .map_or(true, |held| T::is_ours(&held.value, ours))
        })
        .collect()
}

pub fn read_singleton<T: Singleton>(
    device: &Ssh,
    name: &str,
) -> anyhow::Result<Option<Held<T::Desired>>> {
    let rows = print::<T>(device)?;
    Ok(by_name::<T>(&rows, name)?.map(|(id, row)| Held {
        id,
        value: T::parse(row),
    }))
}

fn by_name<'r, T: Table>(rows: &'r [Row], name: &str) -> anyhow::Result<Option<(String, &'r Row)>> {
    for row in rows {
        let id = get_id(row).context(T::NAME)?;
        if get(row, "name") == Some(name) {
            return Ok(Some((id, row)));
        }
    }
    Ok(None)
}

pub(crate) struct WireguardInterfaces;

impl Table for WireguardInterfaces {
    type Desired = DesiredWireguardInterface;
    const PATH: &'static str = "/interface/wireguard";
    const NAME: &'static str = "interface wireguard";

    fn add_attributes(d: &Self::Desired) -> Attributes {
        let mut attributes = vec![("name", Some(d.name.clone()))];
        attributes.extend(private_key(d));
        attributes.extend(Self::set_attributes(d));
        attributes
    }

    fn set_attributes(d: &Self::Desired) -> Attributes {
        let mut attributes = vec![
            ("listen-port", Some(d.listen_port.to_string())),
            ("disabled", yes_no(d.disabled)),
        ];
        attributes.extend(d.mtu.map(|mtu| ("mtu", Some(mtu.to_string()))));
        attributes
    }
}

impl Keyed for WireguardInterfaces {
    fn parse(row: &Row, id: &str) -> anyhow::Result<Self::Desired> {
        Ok(DesiredWireguardInterface {
            name: get_required(row, "name", id)?.to_string(),
            listen_port: get_required(row, "listen-port", id)?
                .parse()
                .map_err(|e| anyhow::anyhow!("listen-port is not a u16: {e}"))?,
            public_key_b64: get(row, "public-key").unwrap_or_default().to_owned(),
            private_key: None,
            disabled: get_bool_flag(row, "disabled"),
            mtu: get(row, "mtu")
                .map(|mtu| mtu.parse())
                .transpose()
                .map_err(|e| anyhow::anyhow!("mtu is not a number: {e}"))?,
        })
    }

    fn is_ours(_: &Self::Desired, _: &[String]) -> bool {
        true
    }

    fn plan(current: &[Held<Self::Desired>], desired: &[Self::Desired]) -> Plan<Self::Desired> {
        diff::wireguard_interfaces(current, desired)
    }

    /// The private key goes only where the device holds another one: it is a secret on the wire.
    fn commands(current: &[Held<Self::Desired>], plan: &Plan<Self::Desired>) -> Vec<Command> {
        let unchanged = Plan {
            update: vec![],
            ..plan.clone()
        };
        let updates = plan.update.iter().map(|(id, d)| {
            let mut attributes = Self::set_attributes(d);
            if rekeyed(current, id, d) {
                attributes.extend(private_key(d));
            }
            Command::Set(id.clone(), attributes)
        });
        commands::<Self>(&unchanged)
            .into_iter()
            .chain(updates)
            .collect()
    }

    fn update_note(current: &[Held<Self::Desired>], id: &str, d: &Self::Desired) -> &'static str {
        if rekeyed(current, id, d) {
            " (new key)"
        } else {
            ""
        }
    }
}

fn rekeyed(
    current: &[Held<DesiredWireguardInterface>],
    id: &str,
    d: &DesiredWireguardInterface,
) -> bool {
    current
        .iter()
        .find(|c| c.id == id)
        .is_none_or(|c| c.value.public_key_b64 != d.public_key_b64)
}

fn private_key(d: &DesiredWireguardInterface) -> Option<(&'static str, Option<String>)> {
    d.private_key
        .as_ref()
        .map(|key| ("private-key", Some(key.expose().to_owned())))
}

pub(crate) struct WireguardPeers;

impl Table for WireguardPeers {
    type Desired = DesiredWireguardPeer;
    const PATH: &'static str = "/interface/wireguard/peers";
    const NAME: &'static str = "interface wireguard peers";

    fn add_attributes(d: &Self::Desired) -> Attributes {
        vec![
            ("interface", Some(d.interface.clone())),
            ("comment", Some(d.name.clone())),
            ("public-key", Some(d.public_key_b64.clone())),
            ("allowed-address", Some(d.allowed_address.clone())),
            // An empty value clears an endpoint the device holds; omitting it would keep it.
            (
                "endpoint-address",
                Some(d.endpoint_address.clone().unwrap_or_default()),
            ),
            // Peers have no `unset`; RouterOS's default is `0`, and it refuses an empty value.
            (
                "endpoint-port",
                Some(d.endpoint_port.unwrap_or(0).to_string()),
            ),
            (
                "persistent-keepalive",
                Some(d.persistent_keepalive.unwrap_or(0).to_string()),
            ),
            ("disabled", yes_no(d.disabled)),
        ]
    }
}

impl Keyed for WireguardPeers {
    fn parse(row: &Row, id: &str) -> anyhow::Result<Self::Desired> {
        Ok(DesiredWireguardPeer {
            interface: get_required(row, "interface", id)?.to_string(),
            // RouterOS peers have no `name`; the label is kept in `comment`.
            name: get(row, "comment").unwrap_or_default().to_string(),
            public_key_b64: get(row, "public-key").unwrap_or_default().to_string(),
            allowed_address: get(row, "allowed-address").unwrap_or_default().to_string(),
            endpoint_address: get(row, "endpoint-address").map(str::to_string),
            // RouterOS reads a cleared port, and a keepalive never set, back as `0`.
            endpoint_port: get_opt_u16(row, "endpoint-port")?.filter(|&p| p != 0),
            persistent_keepalive: get_opt_keepalive_seconds(row, "persistent-keepalive")?
                .filter(|&seconds| seconds != 0),
            disabled: get_bool_flag(row, "disabled"),
        })
    }

    fn is_ours(_: &Self::Desired, _: &[String]) -> bool {
        true
    }

    fn plan(current: &[Held<Self::Desired>], desired: &[Self::Desired]) -> Plan<Self::Desired> {
        diff::wireguard_peers(current, desired)
    }
}

pub(crate) struct IpAddresses;

impl Table for IpAddresses {
    type Desired = DesiredIpAddress;
    const PATH: &'static str = "/ip/address";
    const NAME: &'static str = "ip address";

    fn add_attributes(d: &Self::Desired) -> Attributes {
        vec![
            ("address", Some(d.address.clone())),
            ("interface", Some(d.interface.clone())),
            ("disabled", yes_no(d.disabled)),
        ]
    }

    fn set_attributes(d: &Self::Desired) -> Attributes {
        vec![("disabled", yes_no(d.disabled))]
    }
}

impl Keyed for IpAddresses {
    fn parse(row: &Row, id: &str) -> anyhow::Result<Self::Desired> {
        Ok(DesiredIpAddress {
            address: get_required(row, "address", id)?.to_string(),
            interface: get_required(row, "interface", id)?.to_string(),
            disabled: get_bool_flag(row, "disabled"),
        })
    }

    fn is_ours(a: &Self::Desired, ours: &[String]) -> bool {
        diff::is_ours(&a.interface, ours)
    }

    fn plan(current: &[Held<Self::Desired>], desired: &[Self::Desired]) -> Plan<Self::Desired> {
        diff::ip_addresses(current, desired)
    }
}

pub fn read_physically_connected_prefixes(device: &Ssh) -> anyhow::Result<Vec<(String, Ipv4Net)>> {
    physically_connected(&print::<IpAddresses>(device)?)
}

fn physically_connected(rows: &[Row]) -> anyhow::Result<Vec<(String, Ipv4Net)>> {
    let mut prefixes = Vec::new();
    for row in rows {
        let a = parse_held::<IpAddresses>(row)
            .context(IpAddresses::NAME)?
            .value;
        // Every address is a candidate but an orphaned raw id's and the loopback's.
        if crate::diff::is_raw_orphan_id(&a.interface) || a.interface == ROUTER_LOOPBACK {
            continue;
        }
        match address_to_network(&a.address) {
            Ok(network) => prefixes.push((a.interface.clone(), network)),
            Err(e) => {
                tracing::warn!(address = %a.address, interface = %a.interface, error = %e, "skipping unparsable physically-connected address")
            }
        }
    }
    Ok(prefixes)
}

fn address_to_network(address: &str) -> anyhow::Result<Ipv4Net> {
    Ok(sliplib_net::parse_ipv4(address)?.trunc())
}

pub(crate) struct ListMembers;

impl Table for ListMembers {
    type Desired = DesiredListMember;
    const PATH: &'static str = "/interface/list/member";
    const NAME: &'static str = "interface list member";

    fn add_attributes(d: &Self::Desired) -> Attributes {
        vec![
            ("list", Some(d.list.clone())),
            ("interface", Some(d.interface.clone())),
            ("disabled", yes_no(d.disabled)),
        ]
    }

    fn set_attributes(d: &Self::Desired) -> Attributes {
        vec![("disabled", yes_no(d.disabled))]
    }
}

impl Keyed for ListMembers {
    fn parse(row: &Row, id: &str) -> anyhow::Result<Self::Desired> {
        Ok(DesiredListMember {
            list: get_required(row, "list", id)?.to_string(),
            interface: get_required(row, "interface", id)?.to_string(),
            disabled: get_bool_flag(row, "disabled"),
        })
    }

    fn is_ours(m: &Self::Desired, ours: &[String]) -> bool {
        m.list == crate::config::LAN_LIST && diff::is_ours(&m.interface, ours)
    }

    fn plan(current: &[Held<Self::Desired>], desired: &[Self::Desired]) -> Plan<Self::Desired> {
        diff::list_members(current, desired)
    }
}

pub(crate) struct LoopbackBridge;

impl Table for LoopbackBridge {
    type Desired = DesiredBridge;
    const PATH: &'static str = "/interface/bridge";
    const NAME: &'static str = "interface bridge";

    fn add_attributes(d: &Self::Desired) -> Attributes {
        vec![
            ("name", Some(d.name.clone())),
            ("protocol-mode", Some("none".to_owned())),
            ("disabled", yes_no(d.disabled)),
        ]
    }

    fn set_attributes(d: &Self::Desired) -> Attributes {
        vec![("disabled", yes_no(d.disabled))]
    }
}

impl Singleton for LoopbackBridge {
    fn parse(row: &Row) -> Self::Desired {
        DesiredBridge {
            name: get(row, "name").unwrap_or_default().to_string(),
            disabled: get_bool_flag(row, "disabled"),
        }
    }
}

pub(crate) struct Ipv6Addresses;

impl Table for Ipv6Addresses {
    type Desired = DesiredIpv6Address;
    const PATH: &'static str = "/ipv6/address";
    const NAME: &'static str = "ipv6 address";

    fn add_attributes(d: &Self::Desired) -> Attributes {
        let mut attributes = vec![
            ("address", Some(d.address.clone())),
            ("interface", Some(d.interface.clone())),
        ];
        attributes.extend(Self::set_attributes(d));
        attributes
    }

    /// RouterOS rejects `auto-link-local` on an address that is not link-local, whatever the value.
    fn set_attributes(d: &Self::Desired) -> Attributes {
        let mut attributes = vec![("advertise", yes_no(d.advertise))];
        if let Some(auto_link_local) = d.auto_link_local {
            attributes.push(("auto-link-local", yes_no(auto_link_local)));
        }
        attributes.push(("disabled", yes_no(d.disabled)));
        attributes
    }
}

impl Keyed for Ipv6Addresses {
    fn parse(row: &Row, id: &str) -> anyhow::Result<Self::Desired> {
        Ok(DesiredIpv6Address {
            address: get_required(row, "address", id)?.to_string(),
            interface: get_required(row, "interface", id)?.to_string(),
            advertise: get_bool_flag(row, "advertise"),
            auto_link_local: Some(get_bool_flag(row, "auto-link-local")),
            disabled: get_bool_flag(row, "disabled"),
        })
    }

    /// RouterOS gives every link the same generated link-local, and its DAD marks all but one
    /// invalid; the loopback's would be redistributed into OSPF. So no generated one is kept.
    fn is_ours(a: &Self::Desired, ours: &[String]) -> bool {
        diff::is_ours(&a.interface, ours)
    }

    fn plan(current: &[Held<Self::Desired>], desired: &[Self::Desired]) -> Plan<Self::Desired> {
        diff::ipv6_addresses(current, desired)
    }
}

pub(crate) struct OspfInstance;

impl Table for OspfInstance {
    type Desired = DesiredOspfInstance;
    const PATH: &'static str = "/routing/ospf/instance";
    const NAME: &'static str = "routing ospf instance";

    fn add_attributes(d: &Self::Desired) -> Attributes {
        let mut attributes = vec![("name", Some(d.name.clone()))];
        attributes.extend(Self::set_attributes(d));
        attributes
    }

    fn set_attributes(d: &Self::Desired) -> Attributes {
        let redistribute = if d.redistribute_connected {
            "connected"
        } else {
            ""
        };
        vec![
            ("version", Some(d.version.to_string())),
            ("router-id", Some(d.router_id.to_string())),
            ("redistribute", Some(redistribute.to_owned())),
            ("disabled", yes_no(d.disabled)),
        ]
    }
}

impl Singleton for OspfInstance {
    fn parse(row: &Row) -> Self::Desired {
        DesiredOspfInstance {
            name: get(row, "name").unwrap_or_default().to_string(),
            version: get(row, "version").unwrap_or("3").parse().unwrap_or(3),
            router_id: get(row, "router-id")
                .unwrap_or_default()
                .parse()
                .unwrap_or(Ipv4Addr::UNSPECIFIED),
            redistribute_connected: get(row, "redistribute")
                .is_some_and(|v| v.split(',').any(|s| s == "connected")),
            disabled: get_bool_flag(row, "disabled"),
        }
    }
}

pub(crate) struct OspfArea;

impl Table for OspfArea {
    type Desired = DesiredOspfArea;
    const PATH: &'static str = "/routing/ospf/area";
    const NAME: &'static str = "routing ospf area";

    fn add_attributes(d: &Self::Desired) -> Attributes {
        let mut attributes = vec![("name", Some(d.name.clone()))];
        attributes.extend(Self::set_attributes(d));
        attributes
    }

    fn set_attributes(d: &Self::Desired) -> Attributes {
        vec![
            ("area-id", Some(d.area_id.clone())),
            ("instance", Some(d.instance.clone())),
            ("disabled", yes_no(d.disabled)),
        ]
    }
}

impl Singleton for OspfArea {
    fn parse(row: &Row) -> Self::Desired {
        DesiredOspfArea {
            name: get(row, "name").unwrap_or_default().to_string(),
            area_id: get(row, "area-id").unwrap_or_default().to_string(),
            instance: get(row, "instance").unwrap_or_default().to_string(),
            disabled: get_bool_flag(row, "disabled"),
        }
    }
}

pub(crate) struct BfdConfigurations;

impl Table for BfdConfigurations {
    type Desired = DesiredBfdConfiguration;
    const PATH: &'static str = "/routing/bfd/configuration";
    const NAME: &'static str = "routing bfd configuration";

    fn add_attributes(d: &Self::Desired) -> Attributes {
        vec![
            ("interfaces", Some(d.interfaces.clone())),
            ("min-rx", Some(d.min_rx.clone())),
            ("min-tx", Some(d.min_tx.clone())),
            ("multiplier", Some(d.multiplier.to_string())),
        ]
    }
}

impl Keyed for BfdConfigurations {
    fn parse(row: &Row, id: &str) -> anyhow::Result<Self::Desired> {
        Ok(DesiredBfdConfiguration {
            interfaces: get_required(row, "interfaces", id)?.to_string(),
            min_rx: get_opt_duration(row, "min-rx")?.unwrap_or_default(),
            min_tx: get_opt_duration(row, "min-tx")?.unwrap_or_default(),
            multiplier: get_opt_u16(row, "multiplier")?.unwrap_or_default(),
        })
    }

    fn is_ours(_: &Self::Desired, _: &[String]) -> bool {
        true
    }

    fn plan(current: &[Held<Self::Desired>], desired: &[Self::Desired]) -> Plan<Self::Desired> {
        diff::bfd_configurations(current, desired)
    }
}

pub(crate) struct OspfInterfaceTemplates;

impl Table for OspfInterfaceTemplates {
    type Desired = DesiredOspfInterfaceTemplate;
    const PATH: &'static str = "/routing/ospf/interface-template";
    const NAME: &'static str = "routing ospf interface-template";

    fn add_attributes(d: &Self::Desired) -> Attributes {
        let mut attributes = vec![
            ("interfaces", Some(d.interfaces.clone())),
            ("area", Some(d.area.clone())),
        ];
        attributes.extend(d.type_.clone().map(|t| ("type", Some(t))));
        attributes.extend(
            d.hello_interval
                .clone()
                .map(|h| ("hello-interval", Some(h))),
        );
        attributes.extend(
            d.dead_interval
                .clone()
                .map(|dead| ("dead-interval", Some(dead))),
        );
        if d.passive {
            attributes.push(("passive", None));
        }
        attributes.push(("use-bfd", yes_no(d.use_bfd)));
        attributes.push(("disabled", yes_no(d.disabled)));
        attributes.extend(d.cost.map(|c| ("cost", Some(c.to_string()))));
        attributes
    }
}

impl Keyed for OspfInterfaceTemplates {
    fn parse(row: &Row, id: &str) -> anyhow::Result<Self::Desired> {
        Ok(DesiredOspfInterfaceTemplate {
            interfaces: get_required(row, "interfaces", id)?.to_string(),
            area: get(row, "area").unwrap_or_default().to_string(),
            type_: get(row, "type").map(str::to_string),
            cost: get_opt_u16(row, "cost")?,
            hello_interval: get_opt_duration(row, "hello-interval")?,
            dead_interval: get_opt_duration(row, "dead-interval")?,
            passive: get_bool_flag(row, "passive"),
            use_bfd: get_bool_flag(row, "use-bfd"),
            disabled: get_bool_flag(row, "disabled"),
        })
    }

    fn is_ours(_: &Self::Desired, _: &[String]) -> bool {
        true
    }

    fn plan(current: &[Held<Self::Desired>], desired: &[Self::Desired]) -> Plan<Self::Desired> {
        diff::ospf_interface_templates(current, desired)
    }

    fn commands(current: &[Held<Self::Desired>], plan: &Plan<Self::Desired>) -> Vec<Command> {
        let unsets = diff::passive_to_unset(current, plan)
            .into_iter()
            .map(|id| Command::Unset(id, "passive"));
        commands::<Self>(plan).into_iter().chain(unsets).collect()
    }
}

pub(crate) struct BgpNetworks;

impl Table for BgpNetworks {
    type Desired = DesiredAddressListEntry;
    const PATH: &'static str = "/ip/firewall/address-list";
    const NAME: &'static str = "ip firewall address-list";

    fn add_attributes(d: &Self::Desired) -> Attributes {
        vec![
            ("list", Some(d.list.clone())),
            ("address", Some(d.address.clone())),
            ("disabled", yes_no(d.disabled)),
        ]
    }

    fn set_attributes(d: &Self::Desired) -> Attributes {
        vec![("disabled", yes_no(d.disabled))]
    }
}

impl Keyed for BgpNetworks {
    fn parse(row: &Row, id: &str) -> anyhow::Result<Self::Desired> {
        Ok(DesiredAddressListEntry {
            list: get_required(row, "list", id)?.to_string(),
            address: get_required(row, "address", id)?.to_string(),
            disabled: get_bool_flag(row, "disabled"),
        })
    }

    fn is_ours(e: &Self::Desired, _ours: &[String]) -> bool {
        e.list == crate::config::BGP_NETWORKS_LIST
    }

    fn plan(current: &[Held<Self::Desired>], desired: &[Self::Desired]) -> Plan<Self::Desired> {
        diff::bgp_networks(current, desired)
    }
}

pub(crate) struct BgpInstance;

impl Table for BgpInstance {
    type Desired = DesiredBgpInstance;
    const PATH: &'static str = "/routing/bgp/instance";
    const NAME: &'static str = "routing bgp instance";

    fn add_attributes(d: &Self::Desired) -> Attributes {
        let mut attributes = vec![("name", Some(d.name.clone()))];
        attributes.extend(Self::set_attributes(d));
        attributes
    }

    fn set_attributes(d: &Self::Desired) -> Attributes {
        vec![
            ("as", Some(d.as_number.to_string())),
            ("router-id", Some(d.router_id.to_string())),
            ("routing-table", Some(d.routing_table.clone())),
            ("disabled", yes_no(d.disabled)),
        ]
    }
}

impl Singleton for BgpInstance {
    fn parse(row: &Row) -> Self::Desired {
        DesiredBgpInstance {
            name: get(row, "name").unwrap_or_default().to_string(),
            as_number: get(row, "as").unwrap_or("0").parse().unwrap_or(0),
            router_id: get(row, "router-id")
                .unwrap_or_default()
                .parse()
                .unwrap_or(Ipv4Addr::UNSPECIFIED),
            routing_table: get(row, "routing-table").unwrap_or_default().to_string(),
            disabled: get_bool_flag(row, "disabled"),
        }
    }
}

pub(crate) struct BgpConnections;

impl Table for BgpConnections {
    type Desired = DesiredBgpConnection;
    const PATH: &'static str = "/routing/bgp/connection";
    const NAME: &'static str = "routing bgp connection";

    fn add_attributes(d: &Self::Desired) -> Attributes {
        vec![
            ("name", Some(d.name.clone())),
            ("instance", Some(d.instance.clone())),
            ("local.role", Some(d.local_role.clone())),
            ("multihop", yes_no(d.multihop)),
            ("afi", Some(d.afi.clone())),
            ("output.network", Some(d.output_network.clone())),
            ("disabled", yes_no(d.disabled)),
            ("local.address", Some(d.local_address.to_string())),
            ("remote.address", Some(d.remote_address.to_string())),
        ]
    }
}

impl Keyed for BgpConnections {
    fn parse(row: &Row, id: &str) -> anyhow::Result<Self::Desired> {
        Ok(DesiredBgpConnection {
            name: get_required(row, "name", id)?.to_string(),
            instance: get(row, "instance").unwrap_or_default().to_string(),
            local_address: get(row, "local.address")
                .unwrap_or_default()
                .parse()
                .unwrap_or(Ipv6Addr::UNSPECIFIED),
            local_role: get(row, "local.role").unwrap_or_default().to_string(),
            remote_address: get(row, "remote.address")
                .unwrap_or_default()
                .parse()
                .unwrap_or(Ipv6Addr::UNSPECIFIED),
            // Top-level, not under `local.`/`remote.`/`output.`.
            multihop: get_bool_flag(row, "multihop"),
            afi: get(row, "afi").unwrap_or_default().to_string(),
            output_network: get(row, "output.network").unwrap_or_default().to_string(),
            disabled: get_bool_flag(row, "disabled"),
        })
    }

    fn is_ours(_: &Self::Desired, _: &[String]) -> bool {
        true
    }

    fn plan(current: &[Held<Self::Desired>], desired: &[Self::Desired]) -> Plan<Self::Desired> {
        diff::bgp_connections(current, desired)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::held;
    use sliplib_secrets::wireguard::PrivateKey;
    use sliplib_secrets::wireguard::fixture_key;

    fn row(pairs: &[(&str, &str)]) -> Row {
        pairs
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect()
    }

    #[test]
    fn a_table_printed_as_json_reads_as_rows_of_text() {
        let printed = r#"[{".id":"*1","disabled":false,"mtu":1440,"comment":"123","allowed-address":["0.0.0.0/0","::/0"],"client-allowed-address":[],"endpoint-address":"","cleared":null},{".id":"*2"}]"#;
        let read = rows(&format!("{printed}\r\n")).unwrap();
        assert_eq!(
            read,
            [
                row(&[
                    (".id", "*1"),
                    ("disabled", "false"),
                    ("mtu", "1440"),
                    ("comment", "123"),
                    ("allowed-address", "0.0.0.0/0,::/0"),
                ]),
                row(&[(".id", "*2")]),
            ]
        );
    }

    #[test]
    fn a_print_that_is_no_table_is_quoted_only_when_it_is_no_json() {
        let message = "bad parameter show-sensitive (line 1 column 60)";
        let error = format!("{:#}", rows(message).unwrap_err());
        assert!(error.contains(message), "{error}");
        let key = fixture_key("own");
        for printed in [
            format!(r#"{{"private-key":"{key}"}}"#),
            format!(r#"warning: x [{{"private-key":"{key}"}}]"#),
        ] {
            let error = format!("{:#}", rows(&printed).unwrap_err());
            assert!(!error.contains(&key), "{error}");
        }
    }

    #[test]
    fn a_duration_reads_back_as_the_generator_writes_it() {
        for (printed, read) in [
            ("00:00:25", "25s"),
            ("00:01:00", "60s"),
            ("00:00:00.500", "500ms"),
            ("00:00:01", "1s"),
            ("00:00:01.500", "1500ms"),
            ("1d02:00:00", "93600s"),
            ("2w1d00:00:01.250", "1296001250ms"),
        ] {
            let r = row(&[("min-rx", printed)]);
            assert_eq!(
                get_opt_duration(&r, "min-rx").unwrap().as_deref(),
                Some(read),
                "{printed}"
            );
        }
        let error = get_opt_duration(&row(&[("min-rx", "25s")]), "min-rx").unwrap_err();
        assert!(format!("{error:#}").contains("min-rx"), "{error:#}");
    }

    #[test]
    fn a_print_asks_for_no_secret_and_keeps_a_durations_milliseconds() {
        let command = print_command("/routing/bfd/configuration");
        assert!(
            command.contains("[/routing/bfd/configuration/print detail as-value]")
                && command.contains(":tostr")
                && command.contains("options=json.no-string-conversion"),
            "{command}"
        );
    }

    #[test]
    fn a_command_is_one_cli_line_with_every_value_quoted() {
        let path = "/interface/wireguard/peers";
        let attributes = vec![
            ("comment", Some("a\"b\\c$d?e\nf".to_owned())),
            ("endpoint-address", Some(String::new())),
            ("passive", None),
        ];
        assert_eq!(
            Command::Add(attributes.clone()).line(path),
            r#"/interface/wireguard/peers/add comment="a\"b\\c\$d\?e\0Af" endpoint-address="" passive"#
        );
        assert_eq!(
            Command::Set("*1".to_owned(), attributes[1..].to_vec()).line(path),
            r#"/interface/wireguard/peers/set numbers="*1" endpoint-address="" passive"#
        );
        assert_eq!(
            Command::Remove("*1".to_owned()).line(path),
            r#"/interface/wireguard/peers/remove numbers="*1""#
        );
        assert_eq!(
            Command::Unset("*1".to_owned(), "passive").line(path),
            r#"/interface/wireguard/peers/unset numbers="*1" value-name="passive""#
        );
    }

    #[test]
    fn a_tables_commands_go_as_one_line() {
        assert_eq!(
            script(&["/a/remove numbers=\"*1\"".to_owned(), "/a/add".to_owned()]),
            "{ /a/remove numbers=\"*1\"; /a/add }\n"
        );
    }

    #[test]
    fn parses_wireguard_interface_row() {
        let mut r = row(&[
            (".id", "*1"),
            ("name", "mesh-east"),
            ("listen-port", "51820"),
            ("private-key", "*****"),
            ("public-key", "abc="),
        ]);
        let iface = WireguardInterfaces::parse(&r, "*1").unwrap();
        assert_eq!(iface.name, "mesh-east");
        assert_eq!(iface.listen_port, 51820);
        assert_eq!(
            (iface.public_key_b64.as_str(), iface.private_key),
            ("abc=", None)
        );
        assert!(!iface.disabled);
        assert_eq!(iface.mtu, None);

        r.insert("mtu".to_string(), "1420".to_string());
        assert_eq!(
            WireguardInterfaces::parse(&r, "*1").unwrap().mtu,
            Some(1420)
        );
    }

    #[test]
    fn a_device_that_hides_the_private_key_is_compared_by_its_public_key() {
        let key = PrivateKey::from(fixture_key("own").as_str());
        let desired =
            crate::config::desired_wireguard_interface("mesh-east", 51820, &key, None).unwrap();
        let shown = row(&[
            (".id", "*1"),
            ("name", "mesh-east"),
            ("listen-port", "51820"),
            ("private-key", "*****"),
            ("public-key", &key.public_key().unwrap()),
        ]);
        let held = footprint::<WireguardInterfaces>(std::slice::from_ref(&shown), &[]).unwrap();
        assert!(diff::wireguard_interfaces(&held, std::slice::from_ref(&desired)).is_empty());

        let mut rekeyed = shown;
        rekeyed.insert("public-key".to_owned(), fixture_key("other"));
        let held = footprint::<WireguardInterfaces>(&[rekeyed], &[]).unwrap();
        assert_eq!(
            diff::wireguard_interfaces(&held, &[desired]).update.len(),
            1
        );
    }

    #[test]
    fn an_update_writes_the_private_key_only_where_the_public_key_differs() {
        let key = PrivateKey::from(fixture_key("own").as_str());
        let desired =
            crate::config::desired_wireguard_interface("mesh-east", 51821, &key, None).unwrap();
        let mut on_device = desired.clone();
        on_device.listen_port = 51820;
        on_device.private_key = None;
        let sets_key = |public_key: String| {
            let mut held = on_device.clone();
            held.public_key_b64 = public_key;
            let plan = Plan {
                add: vec![],
                update: vec![("*1".to_owned(), desired.clone())],
                remove: vec![],
            };
            let commands =
                WireguardInterfaces::commands(&[crate::test_support::held("*1", held)], &plan);
            let [Command::Set(_, attributes)] = &commands[..] else {
                panic!("one set");
            };
            attributes.iter().any(|(k, _)| *k == "private-key")
        };
        assert!(!sets_key(desired.public_key_b64.clone()));
        assert!(sets_key(fixture_key("other")));
    }

    #[test]
    fn interfaces_are_removed_then_added_with_the_desired_key_then_updated() {
        let interface = |name: &str, label: &str| {
            let key = PrivateKey::from(fixture_key(label).as_str());
            crate::config::desired_wireguard_interface(name, 51820, &key, None).unwrap()
        };
        let added = interface("mesh-new", "new");
        let updated = interface("mesh-east", "east");
        let plan = Plan {
            add: vec![added.clone()],
            update: vec![("*1".to_owned(), updated.clone())],
            remove: vec!["*2".to_owned()],
        };
        let held = crate::test_support::held("*1", updated);
        let commands = WireguardInterfaces::commands(&[held], &plan);
        let [
            Command::Remove(removed),
            Command::Add(attributes),
            Command::Set(set, _),
        ] = &commands[..]
        else {
            panic!("a remove, an add and a set, in that order");
        };
        assert_eq!((removed.as_str(), set.as_str()), ("*2", "*1"));
        let written = |key: &str| {
            attributes
                .iter()
                .find(|(k, _)| *k == key)
                .map(|(_, v)| v.clone())
        };
        assert_eq!(written("name"), Some(Some("mesh-new".to_owned())));
        assert_eq!(written("private-key"), Some(Some(fixture_key("new"))));
    }

    #[test]
    fn a_dynamic_row_on_our_interface_is_not_ours() {
        let address = |id: &str, address: &str, dynamic: &str| {
            row(&[
                (".id", id),
                ("address", address),
                ("interface", "mesh-east"),
                ("dynamic", dynamic),
            ])
        };
        let rows = [
            address("*1", "fe80::2/64", "false"),
            address("*2", "fe80::9/64", "true"),
        ];
        let held = footprint::<Ipv6Addresses>(&rows, &["mesh-east".to_owned()]).unwrap();
        let ids: Vec<&str> = held.iter().map(|h| h.id.as_str()).collect();
        assert_eq!(ids, ["*1"]);
    }

    #[test]
    fn a_peer_row_reads_whole_with_its_label_from_the_comment() {
        let r = row(&[
            (".id", "*2"),
            ("interface", "mesh-east"),
            ("comment", "east1"),
            ("public-key", "pub="),
            ("allowed-address", "0.0.0.0/0,::/0"),
            ("endpoint-address", "192.0.2.2"),
            ("endpoint-port", "51820"),
            ("persistent-keepalive", "00:00:25"),
            ("disabled", "true"),
        ]);
        assert_eq!(
            WireguardPeers::parse(&r, "*2").unwrap(),
            DesiredWireguardPeer {
                interface: "mesh-east".to_string(),
                name: "east1".to_string(),
                public_key_b64: "pub=".to_string(),
                allowed_address: "0.0.0.0/0,::/0".to_string(),
                endpoint_address: Some("192.0.2.2".to_string()),
                endpoint_port: Some(51820),
                persistent_keepalive: Some(25),
                disabled: true,
            }
        );
    }

    #[test]
    fn an_ospf_template_is_passive_only_where_the_key_is_there() {
        let mut r = row(&[
            (".id", "*1"),
            ("interfaces", "mesh-east"),
            ("area", "backbone"),
            ("type", "ptp"),
            ("cost", "20"),
            ("hello-interval", "00:00:10"),
            ("dead-interval", "00:00:40"),
            ("use-bfd", "true"),
            ("disabled", "true"),
        ]);
        let mut expected = DesiredOspfInterfaceTemplate {
            type_: Some("ptp".to_string()),
            cost: Some(20),
            hello_interval: Some("10s".to_string()),
            dead_interval: Some("40s".to_string()),
            use_bfd: true,
            disabled: true,
            ..template("mesh-east", false)
        };
        assert_eq!(OspfInterfaceTemplates::parse(&r, "*1").unwrap(), expected);

        r.insert("passive".to_string(), "true".to_string());
        expected.passive = true;
        assert_eq!(OspfInterfaceTemplates::parse(&r, "*1").unwrap(), expected);
    }

    #[test]
    fn a_bfd_row_reads_as_its_interface_intervals_and_multiplier() {
        let r = row(&[
            (".id", "*1"),
            ("interfaces", "mesh-east"),
            ("min-rx", "00:00:00.300"),
            ("min-tx", "00:00:00.400"),
            ("multiplier", "5"),
        ]);
        assert_eq!(
            BfdConfigurations::parse(&r, "*1").unwrap(),
            DesiredBfdConfiguration {
                interfaces: "mesh-east".to_string(),
                min_rx: "300ms".to_string(),
                min_tx: "400ms".to_string(),
                multiplier: 5,
            }
        );
    }

    fn ipv6_address(address: &str, auto_link_local: Option<bool>) -> DesiredIpv6Address {
        DesiredIpv6Address {
            address: address.to_string(),
            interface: "router-lo".to_string(),
            advertise: false,
            auto_link_local,
            disabled: false,
        }
    }

    #[test]
    fn ipv6_address_settings_send_auto_link_local_only_when_set() {
        let settings = Ipv6Addresses::set_attributes(&ipv6_address("3fff::1/128", None));
        assert!(settings.iter().all(|(key, _)| *key != "auto-link-local"));
        let settings = Ipv6Addresses::set_attributes(&ipv6_address("fe80::1/64", Some(false)));
        assert!(settings.contains(&("auto-link-local", Some("no".to_owned()))));
    }

    #[test]
    fn parses_ipv6_address_row() {
        for (advertise, auto_link_local) in [(true, false), (false, true)] {
            let r = row(&[
                (".id", "*1"),
                ("address", "3fff::1/128"),
                ("interface", "router-lo"),
                ("advertise", &advertise.to_string()),
                ("auto-link-local", &auto_link_local.to_string()),
            ]);
            assert_eq!(
                Ipv6Addresses::parse(&r, "*1").unwrap(),
                DesiredIpv6Address {
                    advertise,
                    ..ipv6_address("3fff::1/128", Some(auto_link_local))
                }
            );
        }
    }

    #[test]
    fn parses_bgp_connection_row_with_ipv6_addresses_and_multihop_afi() {
        let r = row(&[
            (".id", "*1"),
            ("name", "bgp-east"),
            ("instance", "default"),
            ("local.address", "3fff::1"),
            ("local.role", "ibgp"),
            ("remote.address", "3fff::2"),
            ("multihop", "true"),
            ("afi", "ip"),
            ("output.network", "bgp-networks"),
        ]);
        assert_eq!(
            BgpConnections::parse(&r, "*1").unwrap(),
            DesiredBgpConnection {
                name: "bgp-east".to_string(),
                instance: "default".to_string(),
                local_address: "3fff::1".parse().unwrap(),
                local_role: "ibgp".to_string(),
                remote_address: "3fff::2".parse().unwrap(),
                multihop: true,
                afi: "ip".to_string(),
                output_network: "bgp-networks".to_string(),
                disabled: false,
            }
        );
    }

    #[test]
    fn passive_ospf_template_writes_the_valueless_passive_flag() {
        let d = template("router-lo", true);
        let add = OspfInterfaceTemplates::add_attributes(&d);
        assert!(add.contains(&("passive", None)));
        let set = OspfInterfaceTemplates::set_attributes(&d);
        assert!(set.contains(&("passive", None)));
    }

    #[test]
    fn peer_without_endpoint_clears_endpoint_address() {
        let d = DesiredWireguardPeer {
            interface: "mesh-a".to_string(),
            name: "node-a".to_string(),
            public_key_b64: fixture_key("node-a"),
            allowed_address: "0.0.0.0/0".to_string(),
            endpoint_address: None,
            endpoint_port: None,
            persistent_keepalive: None,
            disabled: false,
        };
        let set = WireguardPeers::set_attributes(&d);
        for attribute in [
            ("endpoint-address", Some(String::new())),
            ("endpoint-port", Some("0".to_owned())),
            ("persistent-keepalive", Some("0".to_owned())),
        ] {
            assert!(set.contains(&attribute), "{attribute:?}");
        }
    }

    #[test]
    fn a_peer_value_written_as_zero_reads_back_as_none() {
        for (key, written) in [("endpoint-port", "0"), ("persistent-keepalive", "00:00:00")] {
            let r = row(&[(".id", "*1"), ("interface", "mesh-a"), (key, written)]);
            let peer = WireguardPeers::parse(&r, "*1").unwrap();
            assert_eq!(
                (peer.endpoint_port, peer.persistent_keepalive),
                (None, None),
                "{key}={written}"
            );
        }
    }

    #[test]
    fn an_ospf_instance_redistributes_connected_only_when_its_list_holds_it() {
        for (redistribute, connected) in [("static,connected", true), ("static", false)] {
            let r = row(&[
                (".id", "*1"),
                ("name", "default"),
                ("redistribute", redistribute),
            ]);
            assert_eq!(
                OspfInstance::parse(&r).redistribute_connected,
                connected,
                "{redistribute}"
            );
        }
    }

    /// Rows on interfaces ours, foreign, look-alike and orphaned, each with `address`.
    fn rows_on_interfaces(address: &str) -> Vec<Row> {
        ["wg-east", "router-lo", "ether1", "wg-west", "*16"]
            .iter()
            .zip(1..)
            .map(|(interface, id)| {
                row(&[
                    (".id", &format!("*{id}")),
                    ("address", address),
                    ("interface", interface),
                    ("list", crate::config::LAN_LIST),
                ])
            })
            .collect()
    }

    fn ours() -> Vec<String> {
        vec!["wg-east".to_owned(), "router-lo".to_owned()]
    }

    const OURS: [&str; 3] = ["wg-east", "router-lo", "*16"];

    #[test]
    fn the_ip_addresses_read_are_those_on_this_tools_interfaces() {
        let read = footprint::<IpAddresses>(&rows_on_interfaces("192.0.2.1/32"), &ours()).unwrap();
        let interfaces: Vec<&str> = read.iter().map(|a| a.value.interface.as_str()).collect();
        assert_eq!(interfaces, OURS);
    }

    #[test]
    fn the_ipv6_addresses_read_are_those_on_this_tools_interfaces() {
        let read = footprint::<Ipv6Addresses>(&rows_on_interfaces("fe80::1/64"), &ours()).unwrap();
        let interfaces: Vec<&str> = read.iter().map(|a| a.value.interface.as_str()).collect();
        assert_eq!(interfaces, OURS);
    }

    #[test]
    fn the_list_members_read_are_those_of_the_lan_list_on_this_tools_interfaces() {
        let mut rows = rows_on_interfaces("192.0.2.1/32");
        // On an interface of ours, in a list that is not.
        rows.push(row(&[
            (".id", "*9"),
            ("interface", "wg-east"),
            ("list", "WAN"),
        ]));
        let read = footprint::<ListMembers>(&rows, &ours()).unwrap();
        let interfaces: Vec<&str> = read.iter().map(|m| m.value.interface.as_str()).collect();
        assert_eq!(interfaces, OURS);
    }

    #[test]
    fn a_row_that_does_not_parse_is_an_error_and_not_passed_over() {
        let unparsed = vec![row(&[(".id", "*1")])];
        assert!(footprint::<IpAddresses>(&unparsed, &[]).is_err());
        assert!(footprint::<Ipv6Addresses>(&unparsed, &[]).is_err());
        assert!(footprint::<ListMembers>(&unparsed, &[]).is_err());
        assert!(footprint::<BgpNetworks>(&unparsed, &[]).is_err());
        assert!(WireguardInterfaces::parse(&row(&[("listen-port", "51820")]), "*1").is_err());
    }

    #[test]
    fn an_error_in_a_row_names_the_table_it_came_from() {
        let unparsed = [row(&[])];
        let keyed = footprint::<BgpNetworks>(&unparsed, &[]).unwrap_err();
        let singleton = by_name::<OspfArea>(&unparsed, "backbone").unwrap_err();
        for (error, table) in [(keyed, BgpNetworks::NAME), (singleton, OspfArea::NAME)] {
            assert!(format!("{error:#}").contains(table), "{error:#}");
        }
    }

    #[test]
    fn the_physically_connected_subnets_are_every_address_but_the_loopback_and_an_orphan() {
        let rows: Vec<Row> = [
            ("ether1", "203.0.113.1/27"),
            ("wg-east", "198.51.100.129/32"),
            ("router-lo", "198.51.100.2/32"),
            ("*16", "203.0.113.33/27"),
            ("ether2", "not an address"),
        ]
        .iter()
        .zip(1..)
        .map(|((interface, address), id)| {
            row(&[
                (".id", &format!("*{id}")),
                ("address", address),
                ("interface", interface),
            ])
        })
        .collect();
        let connected: Vec<(String, String)> = physically_connected(&rows)
            .unwrap()
            .into_iter()
            .map(|(iface, net)| (iface, net.to_string()))
            .collect();
        assert_eq!(
            connected,
            [
                ("ether1".to_owned(), "203.0.113.0/27".to_owned()),
                ("wg-east".to_owned(), "198.51.100.129/32".to_owned()),
            ]
        );
        assert!(physically_connected(&[row(&[(".id", "*1")])]).is_err());
    }

    fn kinds(commands: &[Command]) -> Vec<String> {
        commands
            .iter()
            .map(|command| match command {
                Command::Remove(id) => format!("remove {id}"),
                Command::Add(_) => "add".to_owned(),
                Command::Set(id, _) => format!("set {id}"),
                Command::Unset(id, property) => format!("unset {id} {property}"),
            })
            .collect()
    }

    fn template(interfaces: &str, passive: bool) -> DesiredOspfInterfaceTemplate {
        DesiredOspfInterfaceTemplate {
            interfaces: interfaces.to_owned(),
            use_bfd: false,
            area: "backbone".to_owned(),
            type_: None,
            cost: None,
            hello_interval: None,
            dead_interval: None,
            passive,
            disabled: false,
        }
    }

    #[test]
    fn a_templates_passive_is_unset_after_every_other_command() {
        let current = held("*1", template("router-lo", true));
        let plan = Plan {
            add: vec![template("wg-east", false)],
            update: vec![("*1".to_owned(), template("router-lo", false))],
            remove: vec!["*4".to_owned()],
        };
        assert_eq!(
            kinds(&OspfInterfaceTemplates::commands(&[current], &plan)),
            ["remove *4", "add", "set *1", "unset *1 passive"]
        );
    }

    #[test]
    fn the_bgp_networks_read_are_those_of_their_own_list() {
        let rows: Vec<Row> = [
            crate::config::BGP_NETWORKS_LIST,
            "other",
            crate::config::BGP_NETWORKS_LIST,
        ]
        .iter()
        .zip(1..)
        .map(|(list, id)| {
            row(&[
                (".id", &format!("*{id}")),
                ("list", list),
                ("address", "192.0.2.0/24"),
            ])
        })
        .collect();
        let read = footprint::<BgpNetworks>(&rows, &[]).unwrap();
        let ids: Vec<&str> = read.iter().map(|e| e.id.as_str()).collect();
        assert_eq!(ids, ["*1", "*3"]);
    }

    #[test]
    fn every_row_of_a_table_only_this_tool_writes_is_read() {
        fn read_whole<T: Keyed>(fields: &[(&str, &str)]) -> bool {
            let mut on_ether = vec![(".id", "*1")];
            on_ether.extend_from_slice(fields);
            footprint::<T>(&[row(&on_ether)], &[]).unwrap().len() == 1
        }
        assert!(read_whole::<WireguardInterfaces>(&[
            ("name", "ether1"),
            ("listen-port", "51820")
        ]));
        assert!(read_whole::<WireguardPeers>(&[("interface", "ether1")]));
        assert!(read_whole::<BfdConfigurations>(&[("interfaces", "ether1")]));
        assert!(read_whole::<OspfInterfaceTemplates>(&[(
            "interfaces",
            "ether1"
        )]));
        assert!(read_whole::<BgpConnections>(&[("name", "ether1")]));
    }

    /// What a row holding only its `name` reads back as once the update is applied to it.
    fn updated<T: Singleton>(name: &str, desired: &T::Desired) -> T::Desired {
        let mut updated = row(&[("name", name)]);
        for (key, value) in T::set_attributes(desired) {
            let read_back = match value.as_deref() {
                Some("yes") => "true".to_owned(),
                Some("no") => "false".to_owned(),
                _ => value.unwrap_or_default(),
            };
            updated.insert(key.to_owned(), read_back);
        }
        T::parse(&updated)
    }

    #[test]
    fn an_updated_singleton_reads_back_as_desired() {
        let name = || "own".to_owned();
        let router_id = Ipv4Addr::new(198, 51, 100, 1);
        let bridge = DesiredBridge {
            name: name(),
            disabled: true,
        };
        assert_eq!(updated::<LoopbackBridge>("own", &bridge), bridge);
        let ospf_instance = DesiredOspfInstance {
            name: name(),
            version: 2,
            router_id,
            redistribute_connected: true,
            disabled: true,
        };
        assert_eq!(
            updated::<OspfInstance>("own", &ospf_instance),
            ospf_instance
        );
        let area = DesiredOspfArea {
            name: name(),
            area_id: "0.0.0.1".to_owned(),
            instance: "other".to_owned(),
            disabled: true,
        };
        assert_eq!(updated::<OspfArea>("own", &area), area);
        let bgp_instance = DesiredBgpInstance {
            name: name(),
            as_number: 64496,
            router_id,
            routing_table: "main".to_owned(),
            disabled: true,
        };
        assert_eq!(updated::<BgpInstance>("own", &bgp_instance), bgp_instance);
    }

    #[test]
    fn a_singleton_is_the_row_of_its_name_and_every_row_before_it_has_an_id() {
        let rows = [
            row(&[(".id", "*1"), ("name", "other")]),
            row(&[(".id", "*2"), ("name", "router-lo")]),
        ];
        let (id, found) = by_name::<LoopbackBridge>(&rows, "router-lo")
            .unwrap()
            .unwrap();
        assert_eq!((id.as_str(), get(found, "name")), ("*2", Some("router-lo")));
        assert!(
            by_name::<LoopbackBridge>(&rows, "absent")
                .unwrap()
                .is_none()
        );
        let before_without_id = [
            row(&[("name", "other")]),
            row(&[(".id", "*2"), ("name", "router-lo")]),
        ];
        assert!(by_name::<LoopbackBridge>(&before_without_id, "router-lo").is_err());
    }
}
