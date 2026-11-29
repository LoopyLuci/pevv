//! Binding Transferd peers to the vault's device roster (docs/TRANSPORT.md section 4.2 and 5.3).
//!
//! Each roster entry may carry `node {id, fp}` inside the sealed vault meta. This module turns the
//! entries (as the host reads them from the unlocked vault) into what the transport needs: the
//! nodes that may sync, which node belongs to which roster device, and which nodes must be cut off
//! because their roster device was revoked. Pure and without I/O, so the desktop shell, the tests
//! and a future Android host all apply the same rules.
//!
//! Trust: a roster is sealed under the vault key, so only a holder of that key could have written
//! a binding. That is the trust boundary of the vault already (section 4.2), and a binding adds
//! no new one. A binding by itself does not open a session: dialling a never-invited peer needs
//! the upstream `pair_trusted` (U3).

use std::collections::{BTreeMap, BTreeSet};

/// One roster device as the host reads it from the sealed meta.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RosterEntry {
    /// The PEVV roster id of the device (not the node id).
    pub device: String,
    /// The name shown in the roster.
    pub name: String,
    /// `node.id`: the Ed25519 public key, 64 hex.
    pub node_id: String,
    /// `node.fp`: the key fingerprint, 64 hex.
    pub fp: String,
}

/// A peer bound to a roster device.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Binding {
    /// The roster device id.
    pub device: String,
    /// Its name in the roster.
    pub name: String,
    /// Its node id (lowercase).
    pub node_id: String,
    /// Its key fingerprint (lowercase).
    pub fp: String,
}

/// What the roster says the transport should do.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Derived {
    /// Peers bound to roster devices that are not revoked (this device excluded), sorted by node id.
    pub bindings: Vec<Binding>,
    /// Nodes of revoked roster devices: stop using them now.
    pub revoked_nodes: Vec<String>,
    /// Roster device ids whose binding was malformed and was ignored.
    pub rejected: Vec<String>,
}

impl Derived {
    /// The node ids that may sync (the allow-list the roster contributes).
    pub fn allow(&self) -> Vec<String> {
        self.bindings.iter().map(|b| b.node_id.clone()).collect()
    }
}

fn hex64(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Derive the transport's view of the roster.
///
/// * a malformed `node` is ignored and reported in `rejected`;
/// * an entry whose device id is in `revoked_devices` contributes its node to `revoked_nodes`
///   and never to `bindings` (revoked wins, as in the roster merge);
/// * if a node id is claimed by two devices and either is revoked, the node is revoked;
/// * this device's own node (`self_node`) is skipped.
pub fn derive(entries: &[RosterEntry], revoked_devices: &[String], self_node: &str) -> Derived {
    let revoked: BTreeSet<&str> = revoked_devices.iter().map(String::as_str).collect();
    let me = self_node.to_ascii_lowercase();
    let mut bound: BTreeMap<String, Binding> = BTreeMap::new();
    let mut cut: BTreeSet<String> = BTreeSet::new();
    let mut rejected = Vec::new();
    for e in entries {
        if !hex64(&e.node_id) || !hex64(&e.fp) {
            rejected.push(e.device.clone());
            continue;
        }
        let node_id = e.node_id.to_ascii_lowercase();
        if node_id == me {
            continue;
        }
        if revoked.contains(e.device.as_str()) {
            cut.insert(node_id);
            continue;
        }
        bound.entry(node_id.clone()).or_insert(Binding {
            device: e.device.clone(),
            name: e.name.clone(),
            node_id,
            fp: e.fp.to_ascii_lowercase(),
        });
    }
    for n in &cut {
        bound.remove(n);
    }
    Derived {
        bindings: bound.into_values().collect(),
        revoked_nodes: cut.into_iter().collect(),
        rejected,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn id(c: char) -> String {
        c.to_string().repeat(64)
    }

    fn e(device: &str, node: &str, fp: &str) -> RosterEntry {
        RosterEntry {
            device: device.into(),
            name: format!("name-{device}"),
            node_id: node.into(),
            fp: fp.into(),
        }
    }

    #[test]
    fn bound_devices_are_allowed_and_this_device_is_skipped() {
        let d = derive(
            &[
                e("d1", &id('a'), &id('1')),
                e("d2", &id('B'), &id('2')),
                e("me", &id('c'), &id('3')),
            ],
            &[],
            &id('c'),
        );
        assert_eq!(d.allow(), vec![id('a'), id('b')]);
        assert_eq!(d.bindings[1].fp, id('2'));
        assert!(d.revoked_nodes.is_empty() && d.rejected.is_empty());
    }

    #[test]
    fn a_revoked_device_loses_its_node_and_revoked_wins_over_a_duplicate() {
        let d = derive(
            &[
                e("d1", &id('a'), &id('1')),
                e("d2", &id('b'), &id('2')),
                e("d3", &id('b'), &id('2')),
            ],
            &["d3".to_string()],
            &id('c'),
        );
        assert_eq!(d.allow(), vec![id('a')]);
        assert_eq!(d.revoked_nodes, vec![id('b')]);
    }

    #[test]
    fn malformed_bindings_are_ignored_and_reported() {
        let d = derive(
            &[e("d1", "short", &id('1')), e("d2", &id('a'), "zz")],
            &[],
            &id('c'),
        );
        assert!(d.bindings.is_empty());
        assert_eq!(d.rejected, vec!["d1".to_string(), "d2".to_string()]);
    }
}
