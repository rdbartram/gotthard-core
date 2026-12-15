//! GOT-42 T12 bench smoke: time to verify 10,000 signed single-shot items
//! (active listed author and removed author with frontier removal-seal proofs).
//!
//! Not gated in CI; run manually in release mode:
//! `cargo test --locked --release -p gotthard-core --test bench_smoke -- --ignored --nocapture`

use gotthard_core::{
    authorship::{AuthorDirectory, RemovalProofs, SpaceAuthorDirectory, SpaceMembershipInterval},
    frontier::{build, prove, verify_pages, FrontierAccumulator},
    history::HistoryChain,
    item::{open_item_with_ref, seal_item_with_hash, ContentType},
    roster::{RemovalSeal, SignerKind, RECOVERY_DELAY_SECS},
    space::SpaceRule,
    ItemId, VecSink,
};
use gotthard_testkit::{sample, HonestServer, TestClient};
use openmls_traits::OpenMlsProvider;
use std::time::Instant;

const ITEM_COUNT: usize = 10_000;
const T0: u64 = 100_000;

#[test]
#[ignore = "bench smoke: run `cargo test --locked --release -p gotthard-core --test bench_smoke -- --ignored --nocapture`"]
fn verify_10k_signed_items_smoke() {
    let mut server = HonestServer::default();
    let (mut writer, _code) = TestClient::first_device(&mut server, sample(T0));
    let mut reader = writer.add_own_device(&mut server, sample(T0 + 10));
    let space = writer.create_space(&mut server, SpaceRule::default());
    let key = writer.spaces[&space].current_history_key().unwrap().clone();
    let author = writer.account.author_ref();
    let membership = [SpaceMembershipInterval {
        space,
        account: writer.device.account,
        first_epoch: key.epoch,
        last_epoch: key.epoch,
    }];
    let mut chain = HistoryChain::new();
    chain.insert(key.clone());

    let payload = [0x42u8; 256];
    let seal_start = Instant::now();
    let mut items = Vec::with_capacity(ITEM_COUNT);
    let mut hashes = Vec::with_capacity(ITEM_COUNT);
    for i in 0..ITEM_COUNT {
        let mut raw_id = [0u8; 16];
        raw_id[..8].copy_from_slice(&(i as u64).to_be_bytes());
        let (sealed, hash) = seal_item_with_hash(
            &key,
            ItemId(raw_id),
            1,
            ContentType::Mail,
            &payload,
            writer.device.signer(),
            author,
            &writer.p,
        )
        .unwrap();
        let trusted_ref = sealed.trusted_ref();
        items.push((sealed, trusted_ref));
        hashes.push(hash);
    }
    let seal_elapsed = seal_start.elapsed();

    // 1) Verify + open 10k items for an active Listed author.
    let mut listed_roster = reader.account.roster().clone();
    let mut sink = VecSink::default();
    let authority = reader
        .account
        .content_read_authority(reader.spaces.values())
        .unwrap();
    let listed_start = Instant::now();
    {
        let mut dir = SpaceAuthorDirectory {
            rosters: &mut listed_roster,
            membership: &membership,
        }
        .for_content(authority.clone());
        for (sealed, expected) in &items {
            let pt = open_item_with_ref(
                sealed,
                expected,
                &chain,
                &mut dir,
                sample(T0 + 20),
                reader.p.crypto(),
                &mut sink,
            )
            .unwrap();
            assert_eq!(pt.len(), payload.len());
        }
    }
    let listed_elapsed = listed_start.elapsed();

    // 2) Build 10k-entry frontier manifest, verify pages, and generate all 10k proofs.
    let manifest_start = Instant::now();
    let manifest = build(&hashes, reader.p.crypto()).unwrap();
    let mut acc = FrontierAccumulator::default();
    for h in &hashes {
        acc.append(*h, reader.p.crypto()).unwrap();
    }
    assert_eq!(manifest.root(), acc.root(reader.p.crypto()).unwrap());
    let pages: Vec<_> = manifest
        .pages(writer.device.account, writer.device.id)
        .collect();
    verify_pages(
        writer.device.account,
        writer.device.id,
        manifest.root(),
        manifest.count(),
        &pages,
        reader.p.crypto(),
    )
    .unwrap();
    let proofs: RemovalProofs = hashes
        .iter()
        .enumerate()
        .map(|(i, h)| (*h, prove(&manifest, i as u64, reader.p.crypto()).unwrap()))
        .collect();
    let manifest_elapsed = manifest_start.elapsed();

    // Remove writer with the 10k-entry RemovalSeal and mature the removal.
    let parent = reader.account.roster().history().last().unwrap().clone();
    let mut next = parent.roster.clone();
    next.prev = parent.hash(reader.p.crypto()).unwrap();
    next.version += 1;
    let removed_entry = next
        .devices
        .iter()
        .find(|e| e.device == writer.device.id)
        .unwrap()
        .clone();
    next.removals = vec![RemovalSeal::from_index(&removed_entry, &acc, reader.p.crypto()).unwrap()];
    next.devices.retain(|e| e.device != writer.device.id);
    let removal = next
        .sign(reader.device.signer(), SignerKind::Device)
        .unwrap();
    reader
        .account
        .roster()
        .apply(removal, sample(T0 + 30), reader.p.crypto())
        .unwrap();
    let after_removal = sample(T0 + 30 + RECOVERY_DELAY_SECS);
    assert!(reader
        .account
        .roster()
        .effective(after_removal)
        .devices
        .iter()
        .all(|d| d.device != writer.device.id));

    // 3) Verify + open 10k items for the Removed author with frontier proofs.
    let removed_start = Instant::now();
    {
        let mut with_proofs = reader.account.roster().with_proofs(&proofs);
        let mut dir = SpaceAuthorDirectory {
            rosters: &mut with_proofs,
            membership: &membership,
        }
        .for_content(authority.clone());
        for (sealed, expected) in &items {
            let pt = open_item_with_ref(
                sealed,
                expected,
                &chain,
                &mut dir,
                after_removal,
                reader.p.crypto(),
                &mut sink,
            )
            .unwrap();
            assert_eq!(pt.len(), payload.len());
        }
    }
    let removed_elapsed = removed_start.elapsed();

    let listed_us = listed_elapsed.as_secs_f64() * 1e6 / ITEM_COUNT as f64;
    let removed_us = removed_elapsed.as_secs_f64() * 1e6 / ITEM_COUNT as f64;
    println!(
        "bench_smoke ({ITEM_COUNT} items, 256 B payload, {} manifest pages):",
        pages.len()
    );
    println!("  seal 10k items:                     {seal_elapsed:?}");
    println!(
        "  verify+open 10k (Listed author):    {listed_elapsed:?} ({listed_us:.1} us/item, {:.0} items/s)",
        ITEM_COUNT as f64 / listed_elapsed.as_secs_f64()
    );
    println!("  frontier build+pages+10k proofs:    {manifest_elapsed:?}");
    println!(
        "  verify+open 10k (Removed + proof):  {removed_elapsed:?} ({removed_us:.1} us/item, {:.0} items/s)",
        ITEM_COUNT as f64 / removed_elapsed.as_secs_f64()
    );
}
