use gotthard_core::roster::{DeviceRoster, RemovalSeal, RosterEntry};
use openmls_traits::crypto::OpenMlsCrypto;

/// Materialize the transition for fixtures with no previously accepted authored objects.
pub fn empty_index_drops(
    roster: &DeviceRoster,
    dropped: impl Fn(&RosterEntry) -> bool,
    crypto: &impl OpenMlsCrypto,
) -> Vec<RemovalSeal> {
    let mut seals: Vec<_> = roster
        .devices
        .iter()
        .filter(|e| dropped(e))
        .map(|e| RemovalSeal::from_index(e, &Default::default(), crypto).unwrap())
        .collect();
    seals.sort_by_key(|seal| seal.device);
    seals
}
