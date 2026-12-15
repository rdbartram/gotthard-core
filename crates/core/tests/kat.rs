//! Byte-level interoperability checks. Normal runs only read the reviewed fixtures.
mod kat_support;
use gotthard_core::{
    account::Account,
    authorship::{
        ciphertext_hash, sign_object, AuthorRef, SignedKind, SpaceAuthorDirectory,
        SpaceMembershipInterval,
    },
    decode_exact,
    device::Device,
    history::*,
    item::*,
    labels,
    recovery::*,
    roster::{PendingVeto, PendingVetoMessage, RosterView, SignedRoster},
    AccountId, CoreError, DeviceId, ItemId, RecoveryCode, SpaceId, TimeSample, VecSink,
    GOTTHARD_SUITE, MAX_SINGLE_ITEM_BYTES, PROTOCOL_VERSION,
};
use kat_support::{
    identity::{Identity, RECOVERY_PUBLIC},
    provider::SeededProvider,
    unhex, Vectors,
};
use openmls_traits::{crypto::OpenMlsCrypto, OpenMlsProvider};
use tls_codec::{Serialize, VLByteSlice};

fn wire(value: &impl Serialize) -> Vec<u8> {
    value.tls_serialize_detached().unwrap()
}
fn info(label: &str, context: &[u8]) -> Vec<u8> {
    [wire(&VLByteSlice(label.as_bytes())), context.to_vec()].concat()
}

fn item_cases(v: &mut Vectors) {
    let p = SeededProvider::new("item_seal");
    let id = Identity::new();
    let account = AccountId(p.draw());
    let device = DeviceId(p.draw());
    let author = AuthorRef {
        account,
        device,
        roster_version: 0,
    };
    let mut roster = RosterView::genesis(id.roster(&p, account, device), p.crypto()).unwrap();
    let now = TimeSample {
        wall_secs: 1_700_000_000,
        mono_secs: 1,
        boot_id: [1; 16],
    };
    let mut sink = VecSink::default();

    let space = SpaceId(p.draw());
    let item = ItemId(p.draw());
    let key = HistoryKey::from_bytes(space, 7, p.draw());
    let membership = [SpaceMembershipInterval {
        space,
        account,
        first_epoch: key.epoch,
        last_epoch: key.epoch,
    }];
    let mut dir = SpaceAuthorDirectory {
        rosters: &mut roster,
        membership: &membership,
    };
    let mut chain = HistoryChain::new();
    chain.insert(key.clone());
    v.bytes("inputs", "history_key", key.as_bytes());
    v.bytes("inputs", "space_id", &space.0);
    v.bytes("inputs", "item_id", &item.0);
    v.bytes("inputs", "author_account", &account.0);
    v.bytes("inputs", "author_device", &device.0);
    for (i, size) in [0, 255, 256, 1024, 4096, 16384, 65536, MAX_SINGLE_ITEM_BYTES]
        .into_iter()
        .enumerate()
    {
        let case = format!("plaintext_{size}");
        let compact = size > 4096;
        let len = if compact {
            let recipe = v.field(&case, "plaintext_gen", &format!("counter_u8 {size}"));
            let (pattern, count) = recipe.split_once(' ').unwrap();
            assert_eq!(pattern, "counter_u8", "unknown generator in {case}");
            let len: usize = count.parse().unwrap();
            assert_eq!(len, size, "wrong padding-boundary case");
            len
        } else {
            size
        };
        let pt: Vec<u8> = (0..len).map(|i| i as u8).collect();
        let sealed = seal_item(
            &key,
            item,
            0x01020304 + i as u32,
            ContentType::File,
            &pt,
            &id.signer,
            author,
            &p,
        )
        .unwrap();
        let aad = wire(&sealed.header);
        v.text(&case, "expect", "ok");
        v.bytes(&case, "aad", &aad);
        v.bytes(&case, "info", &info(labels::ITEM, &aad));
        v.bytes(&case, "nonce", &sealed.nonce);
        let checked = if compact {
            let digest = p
                .crypto()
                .hash(GOTTHARD_SUITE.hash_algorithm(), &sealed.ct)
                .unwrap();
            v.bytes(&case, "ciphertext_sha256", &digest);
            v.text(&case, "ciphertext_len", &sealed.ct.len().to_string());
            decode_exact(&wire(&sealed)).unwrap()
        } else {
            v.bytes(&case, "plaintext", &pt);
            decode_exact(&v.sealed(&case, &wire(&sealed))).unwrap()
        };
        let opened = open_item(
            &checked,
            space,
            item,
            &chain,
            &mut dir.unmigrated_fixture(),
            now,
            p.crypto(),
            &mut sink,
        )
        .unwrap();
        assert!(opened.as_slice() == pt);
        if size == 255 {
            let mut corrupt = sealed.clone();
            *corrupt.ct.last_mut().unwrap() ^= 1;
            let bad = decode_exact(&v.sealed("tag_bit", &wire(&corrupt))).unwrap();
            v.error(
                "tag_bit",
                open_item(
                    &bad,
                    space,
                    item,
                    &chain,
                    &mut dir.unmigrated_fixture(),
                    now,
                    p.crypto(),
                    &mut sink,
                ),
                CoreError::AuthorSignatureInvalid,
            );
            let mut other = space;
            other.0[0] ^= 1;
            v.bytes("wrong_space", "expected_space", &other.0);
            let bad = decode_exact(&v.sealed("wrong_space", &wire(&sealed))).unwrap();
            v.error(
                "wrong_space",
                open_item(
                    &bad,
                    other,
                    item,
                    &chain,
                    &mut dir.unmigrated_fixture(),
                    now,
                    p.crypto(),
                    &mut sink,
                ),
                CoreError::ItemOpenFailed,
            );
            let mut wrong = sealed;
            wrong.header.item_version ^= 1;
            let frozen = decode_exact(&v.sealed("wrong_item_version", &wire(&wrong))).unwrap();
            v.error(
                "wrong_item_version",
                open_item(
                    &frozen,
                    space,
                    item,
                    &chain,
                    &mut dir.unmigrated_fixture(),
                    now,
                    p.crypto(),
                    &mut sink,
                ),
                CoreError::AuthorSignatureInvalid,
            );
        }
    }
}

fn history_cases(v: &mut Vectors) {
    use gotthard_core::authorship::{
        ciphertext_hash, sign_object, AuthorRef, SignedKind, SpaceAuthorDirectory,
        SpaceMembershipInterval,
    };
    let p = SeededProvider::new("history_wrap");
    let space = SpaceId(p.draw());
    let keys: Vec<_> = (7..=9)
        .map(|e| HistoryKey::from_bytes(space, e, p.draw()))
        .collect();
    let identity = Identity::new();
    let author = AuthorRef {
        account: AccountId([1; 32]),
        device: DeviceId([2; 16]),
        roster_version: 0,
    };
    let mut roster = RosterView::genesis(
        identity.roster(&p, author.account, author.device),
        p.crypto(),
    )
    .unwrap();
    let membership = [SpaceMembershipInterval {
        space,
        account: author.account,
        first_epoch: 7,
        last_epoch: 9,
    }];
    let mut verification = WrapVerification {
        authors: SpaceAuthorDirectory {
            rosters: &mut roster,
            membership: &membership,
        }
        .into_unmigrated_fixture(),
        now: gotthard_testkit::sample(1700000000),
        sink: &mut gotthard_core::VecSink::default(),
    };
    let mut edges = Vec::new();
    for pair in keys.windows(2) {
        let (older, newer) = (&pair[0], &pair[1]);
        let case = format!("edge_{}_{}", older.epoch, newer.epoch);
        let edge = wrap(older, newer, &p, &identity.signer, author).unwrap();
        let aad = [
            &PROTOCOL_VERSION.to_be_bytes()[..],
            &space.0,
            &older.epoch.to_be_bytes(),
            &newer.epoch.to_be_bytes(),
        ]
        .concat();
        v.text(&case, "expect", "ok");
        v.bytes(&case, "info", &info(labels::HISTORY_WRAP, &aad));
        v.bytes(&case, "aad", &aad);
        v.bytes(&case, "nonce", &edge.nonce);
        v.bytes(&case, "newer_key", newer.as_bytes());
        v.bytes(&case, "plaintext", older.as_bytes());
        v.bytes(&case, "author_public_key", identity.signer.public());
        v.bytes(&case, "author_signature", &wire(&edge.author));
        edges.push(decode_exact(&v.sealed(&case, &wire(&edge))).unwrap());
    }
    let recovered = unwrap_chain(&keys[2], &edges, 7, p.crypto(), &mut verification).unwrap();
    assert_eq!(recovered.len(), 3);
    for (opened, expected) in recovered.iter().zip(keys.iter().rev()) {
        assert_eq!((opened.space, opened.epoch), (space, expected.epoch));
        assert!(opened.as_bytes() == expected.as_bytes());
    }
    edges[0].ct[0] ^= 1;
    let case = "corrupt_older_edge";
    edges[0] = decode_exact(&v.sealed(case, &wire(&edges[0]))).unwrap();
    v.error(
        case,
        unwrap_chain(&keys[2], &edges, 7, p.crypto(), &mut verification),
        CoreError::AuthorSignatureInvalid,
    );

    // Authenticate the same damaged ciphertext to exercise the AEAD failure separately.
    let edge = &mut edges[0];
    let aad = [
        &edge.version_tag.to_be_bytes()[..],
        &space.0,
        &edge.from_epoch.to_be_bytes(),
        &edge.to_epoch.to_be_bytes(),
    ]
    .concat();
    edge.author = sign_object(
        SignedKind::HistoryWrap,
        &aad,
        ciphertext_hash(&edge.nonce, &edge.ct, p.crypto()).unwrap(),
        &identity.signer,
        author,
        p.crypto(),
    )
    .unwrap()
    .0;
    let case = "authenticated_corrupt_older_edge";
    *edge = decode_exact(&v.sealed(case, &wire(edge))).unwrap();
    v.error(
        case,
        unwrap_chain(&keys[2], &edges, 7, p.crypto(), &mut verification),
        CoreError::HistoryWrapInvalid,
    );
}

fn archive_cases(v: &mut Vectors) {
    let p = SeededProvider::new("archive_entry");
    let id = AccountId(p.draw());
    let space = SpaceId(p.draw());
    let space_key = HistoryKey::from_bytes(space, 17, p.draw());
    let account_secret = p.draw();
    let group_info = b"archive fixture group info";
    // Create a live public Account, then install our known epoch key. None of the
    // temporary MLS credentials or MLS-generated exporter bytes enter the vector.
    let setup = SeededProvider::new("archive_account_setup");
    let device = Device::generate(&setup, id).unwrap();
    let identity = Identity::new();
    let (mut account, _) = Account::create(
        &setup,
        &device,
        unhex(RECOVERY_PUBLIC),
        identity
            .code
            .seal_keypair(id, setup.crypto())
            .unwrap()
            .public,
        None,
        gotthard_testkit::sample(1),
    )
    .unwrap();
    let epoch = account.epoch();
    let key = HistoryKey::from_bytes(account.id(), epoch, account_secret);
    account.history_mut().insert(key);
    let entry = account.seal_archive(&p, &space_key, group_info).unwrap();
    let aad = [
        &PROTOCOL_VERSION.to_be_bytes()[..],
        &id.0,
        &epoch.to_be_bytes(),
        &space.0,
        &space_key.epoch.to_be_bytes(),
    ]
    .concat();
    let case = "space_history";
    v.text(case, "expect", "ok");
    v.bytes(case, "account_id", &id.0);
    v.bytes(case, "account_key", &account_secret);
    v.bytes(case, "space_id", &space.0);
    v.bytes(case, "space_history_key", space_key.as_bytes());
    v.bytes(case, "group_info", group_info);
    v.bytes(case, "info", &info(labels::ACCOUNT_ARCHIVE, &aad));
    v.bytes(case, "aad", &aad);
    v.bytes(case, "nonce", &entry.nonce);
    let mut sink = gotthard_core::VecSink::default();
    let mut open = |e: &ArchiveEntry| {
        account.open_archive(
            e,
            id,
            epoch,
            space,
            space_key.epoch,
            gotthard_testkit::sample(1),
            p.crypto(),
            &mut sink,
        )
    };
    let mut frozen = decode_exact(&v.sealed(case, &wire(&entry))).unwrap();
    let (opened, gi) = open(&frozen).unwrap();
    assert!(opened.as_bytes() == space_key.as_bytes());
    assert_eq!(
        (opened.space, opened.epoch, gi.as_slice()),
        (space, space_key.epoch, group_info.as_slice())
    );
    frozen.ct[0] ^= 1;
    let wrong = decode_exact(&v.sealed("ciphertext_bit", &wire(&frozen))).unwrap();
    v.error(
        "ciphertext_bit",
        open(&wrong),
        CoreError::AuthorSignatureInvalid,
    );
}

fn recovery_cases(v: &mut Vectors) {
    use openmls_traits::types::HpkeCiphertext;
    use tls_codec::VLBytes;
    let p = SeededProvider::new("recovery_code");
    let identity = Identity::new();
    let account = AccountId(p.draw());
    let group = SpaceId(p.draw());
    let key = HistoryKey::from_bytes(group, 11, p.draw());
    let group_info = b"recovery fixture group info";
    let printed = identity.code.to_printable(p.crypto()).unwrap();
    let code = RecoveryCode::parse(&printed, p.crypto()).unwrap();
    let recipient = code.seal_keypair(account, p.crypto()).unwrap();
    v.bytes("printable", "seed", identity.recovery_seed.as_slice());
    v.text("printable", "expect", "ok");
    v.text("printable", "text", &printed);
    v.bytes("printable", "signing_public", &unhex(RECOVERY_PUBLIC));
    let mut typo = printed.to_string();
    let last = typo.pop().unwrap();
    typo.push(if last == '0' { '1' } else { '0' });
    v.text("bad_checksum", "text", &typo);
    v.error(
        "bad_checksum",
        RecoveryCode::parse(&typo, p.crypto()),
        CoreError::RecoveryCodeChecksum,
    );

    // Immediate tier (spec/02 R1): no history key in the payload.
    let kind_imm = [1u8];
    let aad = [
        &PROTOCOL_VERSION.to_be_bytes()[..],
        &kind_imm,
        &account.0,
        &group.0,
        &key.epoch.to_be_bytes(),
    ]
    .concat();
    let hpke_info = info(labels::RECOVERY_BIND, &aad);
    let payload = [
        &group.0[..],
        &key.epoch.to_be_bytes(),
        &wire(&VLByteSlice(group_info)),
        &[0u8][..], // space_group_infos<V>: empty
    ]
    .concat();
    v.bytes("seal", "account_id", &account.0);
    v.bytes("seal", "group_info", group_info);
    v.bytes("seal", "plaintext", &payload);
    v.bytes("seal", "public_key", &recipient.public);
    v.bytes("seal", "aad", &aad);
    v.bytes("seal", "info", &hpke_info);
    v.bytes(
        "seal",
        "keypair_info",
        &info(
            labels::RECOVERY_BIND,
            &[&PROTOCOL_VERSION.to_be_bytes()[..], &account.0].concat(),
        ),
    );
    v.text("seal", "expect", "ok");

    // History tier: two index commitments, ascending by device.
    let mut roots = [
        IndexCommitment {
            device: DeviceId(p.draw()),
            root: p.draw(),
            count: 5,
        },
        IndexCommitment {
            device: DeviceId(p.draw()),
            root: p.draw(),
            count: 0,
        },
    ];
    roots.sort_by_key(|x| x.device);
    let make = || {
        seal_account_for_recovery(
            &p,
            account,
            &recipient.public,
            &key,
            group_info,
            &[],
            &roots,
        )
        .unwrap()
    };
    let fresh = make();
    let open = |s: &RecoverySeal| open_immediate_seal(&code, s, account, p.crypto());
    let seal: RecoverySeal = decode_exact(&v.frozen("seal", || wire(&fresh.immediate))).unwrap();
    for record in [&seal, &fresh.immediate] {
        let opened = open(record).unwrap();
        assert_eq!(
            (
                opened.account_group,
                opened.account_epoch,
                opened.group_info.as_slice()
            ),
            (group, key.epoch, group_info.as_slice())
        );
        assert!(opened.space_group_infos.is_empty());
    }
    v.bytes("seal", "enc", &seal.kem_output);
    v.bytes("seal", "ciphertext", &seal.ciphertext);
    for (case, enc) in [("ciphertext_bit", false), ("enc_bit", true)] {
        let mut bad = seal.clone();
        if enc {
            bad.kem_output[0] ^= 1;
        } else {
            bad.ciphertext[0] ^= 1;
        }
        let frozen = decode_exact(&v.sealed(case, &wire(&bad))).unwrap();
        v.error(case, open(&frozen), CoreError::RecoveryKeyMismatch);
    }
    // Authentic seals under independently varied sender context. Prove each
    // record opens under that context and is rejected by the production opener.
    for case in ["wrong_info", "wrong_label", "wrong_aad"] {
        let mut chosen_info = hpke_info.clone();
        let mut chosen_aad = aad.clone();
        match case {
            "wrong_label" => chosen_info[1] ^= 1,
            "wrong_info" => *chosen_info.last_mut().unwrap() ^= 1,
            _ => *chosen_aad.last_mut().unwrap() ^= 1,
        }
        v.bytes(case, "sender_info", &chosen_info);
        v.bytes(case, "sender_aad", &chosen_aad);
        let record: RecoverySeal = decode_exact(&v.frozen(case, || {
            let sealed = p
                .crypto()
                .hpke_seal(
                    GOTTHARD_SUITE.hpke_config(),
                    &recipient.public,
                    &chosen_info,
                    &chosen_aad,
                    &payload,
                )
                .unwrap();
            wire(&RecoverySeal {
                kem_output: sealed.kem_output.as_slice().into(),
                ciphertext: sealed.ciphertext.as_slice().into(),
                ..seal.clone()
            })
        }))
        .unwrap();
        let ct = HpkeCiphertext {
            kem_output: VLBytes::from(record.kem_output.clone()),
            ciphertext: VLBytes::from(record.ciphertext.clone()),
        };
        let opened = p
            .crypto()
            .hpke_open(
                GOTTHARD_SUITE.hpke_config(),
                &ct,
                &recipient.private,
                &chosen_info,
                &chosen_aad,
            )
            .unwrap();
        assert!(opened == payload);
        v.error(case, open(&record), CoreError::RecoveryKeyMismatch);
    }

    // History tier (spec/02 R1, Q2.16 round 2): HPKE(history payload) then AEAD under K_esc.
    let kind_hist = [2u8];
    let hist_aad = [
        &PROTOCOL_VERSION.to_be_bytes()[..],
        &kind_hist,
        &account.0,
        &group.0,
        &key.epoch.to_be_bytes(),
    ]
    .concat();
    let hist_payload = [
        key.as_bytes(),
        &key.epoch.to_be_bytes(),
        &wire(&roots.to_vec()),
    ]
    .concat();
    v.bytes("history", "aad", &hist_aad);
    v.bytes("history", "info", &info(labels::RECOVERY_BIND, &hist_aad));
    v.bytes("history", "plaintext", &hist_payload);
    v.bytes("history", "history_key", key.as_bytes());
    v.bytes(
        "history",
        "escrow_info",
        &[
            info(
                labels::RECOVERY_BIND,
                &[
                    &PROTOCOL_VERSION.to_be_bytes()[..],
                    &account.0,
                    &group.0,
                    &key.epoch.to_be_bytes(),
                ]
                .concat(),
            ),
            wire(&VLByteSlice(b"escrow")),
        ]
        .concat(),
    );
    v.text("history", "expect", "ok");
    let hist: RecoverySeal = decode_exact(&v.frozen("history", || wire(&fresh.history))).unwrap();
    let share_bytes = v.frozen("history_share", || fresh.escrow.share.to_vec());
    let share: [u8; ESCROW_SHARE_LEN] = share_bytes.as_slice().try_into().unwrap();
    let open_hist = |s: &RecoverySeal, sh: &[u8; ESCROW_SHARE_LEN]| {
        open_history_seal(
            &code,
            sh,
            s,
            &ImmediateOpened {
                account_group: s.account_group,
                account_epoch: s.account_epoch,
                group_info: Vec::new(),
                space_group_infos: Vec::new(),
            },
            account,
            p.crypto(),
        )
    };
    for (record, sh) in [(&hist, &share), (&fresh.history, &*fresh.escrow.share)] {
        let (opened, got_roots) = open_hist(record, sh).unwrap();
        assert!(opened.as_bytes() == key.as_bytes());
        assert_eq!((opened.space, opened.epoch), (group, key.epoch));
        assert_eq!(got_roots, roots.to_vec());
    }
    let mut wrong_share = share;
    wrong_share[0] ^= 1;
    v.error(
        "history_wrong_share",
        open_hist(&hist, &wrong_share),
        CoreError::RecoveryKeyMismatch,
    );
    // The code alone cannot open the history tier.
    v.error(
        "history_code_alone",
        open(&hist),
        CoreError::RecoveryKeyMismatch,
    );
    let mut bad = hist.clone();
    bad.ciphertext[20] ^= 1;
    let frozen: RecoverySeal =
        decode_exact(&v.sealed("history_ciphertext_bit", &wire(&bad))).unwrap();
    v.error(
        "history_ciphertext_bit",
        open_hist(&frozen, &share),
        CoreError::RecoveryKeyMismatch,
    );
}

fn roster_input(signed: &SignedRoster) -> Vec<u8> {
    let mut bytes = info(labels::ROSTER, &PROTOCOL_VERSION.to_be_bytes());
    bytes.extend(wire(&signed.roster));
    bytes.extend(wire(&signed.reason));
    bytes.extend(wire(&signed.signer_kind));
    bytes.extend(wire(&signed.signer_key));
    bytes
}

fn roster_cases(v: &mut Vectors) {
    let p = SeededProvider::new("roster_sign");
    let id = Identity::new();
    let signed = id.roster(&p, AccountId(p.draw()), DeviceId(p.draw()));
    let case = "genesis";
    v.bytes(case, "signing_seed", id.signing_seed.as_slice());
    v.bytes(case, "public_key", id.signer.public());
    v.bytes(case, "roster", &wire(&signed.roster));
    v.bytes(case, "signed_input", &roster_input(&signed));
    v.bytes(case, "signature", &signed.signature);
    v.bytes(case, "hash", &signed.hash(p.crypto()).unwrap());
    v.text(case, "expect", "ok");
    let mut frozen: SignedRoster = decode_exact(&v.sealed(case, &wire(&signed))).unwrap();
    let view = RosterView::genesis(frozen.clone(), p.crypto()).unwrap();
    assert_eq!(view.history().next().unwrap().roster, signed.roster);
    frozen.signature[0] ^= 1;
    let bad = decode_exact(&v.sealed("signature_bit", &wire(&frozen))).unwrap();
    v.error(
        "signature_bit",
        RosterView::genesis(bad, p.crypto()),
        CoreError::RosterBadSignature,
    );

    use gotthard_core::roster::{ChangeReason, RosterChange, RosterEntry, SignerKind};
    // The parent includes the public key from RFC 8032 test 3 for the device to expire.
    let mut next = signed.roster.clone();
    next.devices.push(RosterEntry {
        device: DeviceId(p.draw()),
        signature_key: unhex("fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025"),
        added_at: next.devices[0].added_at,
    });
    let parent = next.clone().sign(&id.signer, SignerKind::Device).unwrap();
    next.version = 1;
    next.prev = parent.hash(p.crypto()).unwrap();
    let removed = next.devices.pop().unwrap();
    next.removals = vec![gotthard_core::roster::RemovalSeal::from_index(
        &removed,
        &Default::default(),
        p.crypto(),
    )
    .unwrap()];
    let mut recovery = next.clone();
    recovery.removals = vec![gotthard_core::roster::RemovalSeal::unsealed(&removed)];
    let recovery_key = id.code.bind(&unhex(RECOVERY_PUBLIC), p.crypto()).unwrap();
    let held = recovery
        .clone()
        .sign(&recovery_key, SignerKind::Recovery)
        .unwrap();
    let held: SignedRoster = decode_exact(&v.sealed("recovery_drop", &wire(&held))).unwrap();
    let mut peer = RosterView::genesis(parent.clone(), p.crypto()).unwrap();
    let now = gotthard_testkit::sample(1700000000);
    assert!(matches!(
        peer.apply(held, now, p.crypto()).unwrap(),
        RosterChange::PendingRecovery { .. }
    ));
    let invalid = recovery.sign(&id.signer, SignerKind::Device).unwrap();
    let invalid = decode_exact(&v.sealed("unsealed_device_drop", &wire(&invalid))).unwrap();
    let mut peer = RosterView::genesis(parent.clone(), p.crypto()).unwrap();
    v.error(
        "unsealed_device_drop",
        peer.apply(invalid, now, p.crypto()),
        CoreError::Codec,
    );
    let expiry = next
        .sign_with_reason(&id.signer, SignerKind::Device, ChangeReason::Expiry)
        .unwrap();
    let case = "expiry_proposal";
    v.text(case, "expect", "ok");
    v.bytes(case, "parent", &wire(&parent));
    v.bytes(case, "signed_input", &roster_input(&expiry));
    v.bytes(case, "signature", &expiry.signature);
    let child = decode_exact(&v.sealed(case, &wire(&expiry))).unwrap();
    let mut peer = RosterView::genesis(parent, p.crypto()).unwrap();
    assert!(matches!(
        peer.apply(child, gotthard_testkit::sample(1700000000), p.crypto())
            .unwrap(),
        RosterChange::PendingRecovery { .. }
    ));
}

fn removal_manifest_cases(v: &mut Vectors) {
    use gotthard_core::frontier::{
        build, prove, verify, verify_pages, AccumulatorProof, RemovalManifestPage,
    };
    let p = SeededProvider::new("removal_manifest");
    let crypto = p.crypto();
    let account = AccountId([1; 32]);
    let device = DeviceId([2; 16]);
    for n in [0u8, 1, 3, 7] {
        let values: Vec<_> = (0..n).map(|i| [i; 32]).collect();
        let m = build(&values, crypto).unwrap();
        v.bytes(&format!("count_{n}"), "root", &m.root());
        for (page_index, page) in m.pages(account, device).enumerate() {
            let frozen: RemovalManifestPage =
                decode_exact(&v.sealed(&format!("page_{n}_{page_index}"), &wire(&page))).unwrap();
            verify_pages(account, device, m.root(), m.count(), [&frozen], crypto).unwrap();
        }
        for (i, value) in values.iter().enumerate() {
            let proof = prove(&m, i as u64, crypto).unwrap();
            let case = format!("proof_{n}_{i}");
            let frozen: AccumulatorProof = decode_exact(&v.sealed(&case, &wire(&proof))).unwrap();
            verify(value, m.root(), m.count(), &frozen, crypto).unwrap();
            v.error(
                &format!("{case}_wrong_value"),
                verify(&[0xff; 32], m.root(), m.count(), &frozen, crypto),
                CoreError::AuthorNotCovered,
            );
        }
    }
}

fn pending_veto_input(label: &str, proposal_hash: &[u8; 32], signer_device: DeviceId) -> Vec<u8> {
    let mut bytes = info(label, &PROTOCOL_VERSION.to_be_bytes());
    bytes.extend(proposal_hash);
    bytes.extend(signer_device.0);
    bytes
}

fn pending_veto_cases(v: &mut Vectors) {
    use gotthard_core::{
        roster::{RosterChange, RosterEntry, SignerKind},
        VecSink,
    };
    use openmls_traits::{signatures::Signer, types::SignatureScheme};

    let p = SeededProvider::new("pending_veto");
    let id = Identity::new();
    let account = AccountId(p.draw());
    let device_a = DeviceId(p.draw());
    let device_b = DeviceId(p.draw());
    let recovered_device = DeviceId(p.draw());
    let outsider_device = DeviceId(p.draw());
    let mut base = id.roster(&p, account, device_a).roster;
    base.devices.push(RosterEntry {
        device: device_b,
        signature_key: unhex("fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025"),
        added_at: base.devices[0].added_at,
    });
    let parent = base.clone().sign(&id.signer, SignerKind::Device).unwrap();
    let parent_hash = parent.hash(p.crypto()).unwrap();

    let recovery_signer = id.code.bind(&unhex(RECOVERY_PUBLIC), p.crypto()).unwrap();
    let mut rec_roster = base.clone();
    rec_roster.version = 1;
    rec_roster.prev = parent_hash;
    rec_roster.removals = rec_roster
        .devices
        .iter()
        .map(gotthard_core::roster::RemovalSeal::unsealed)
        .collect();
    rec_roster.removals.sort_by_key(|s| s.device);
    rec_roster.devices = vec![RosterEntry {
        device: recovered_device,
        signature_key: unhex("fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025"),
        added_at: 1_700_000_100,
    }];
    let proposal = rec_roster
        .clone()
        .sign(&recovery_signer, SignerKind::Recovery)
        .unwrap();
    let proposal_hash = proposal.hash(p.crypto()).unwrap();

    let now = gotthard_testkit::sample(1_700_000_100);
    let mut signer_view = RosterView::genesis(parent.clone(), p.crypto()).unwrap();
    assert!(matches!(
        signer_view
            .apply(proposal.clone(), now, p.crypto())
            .unwrap(),
        RosterChange::PendingRecovery { .. }
    ));
    let message = signer_view
        .deny_pending(
            proposal_hash,
            &id.signer,
            now,
            p.crypto(),
            &mut VecSink::default(),
        )
        .unwrap();
    let signed_input = pending_veto_input(labels::PENDING_VETO, &proposal_hash, device_a);

    let case = "recovery_veto";
    v.text(case, "expect", "ok");
    v.bytes(case, "signing_seed", id.signing_seed.as_slice());
    v.bytes(case, "public_key", id.signer.public());
    v.bytes(case, "signer_device", &device_a.0);
    v.bytes(case, "parent", &wire(&parent));
    v.bytes(case, "proposal", &wire(&proposal));
    v.bytes(case, "proposal_hash", &proposal_hash);
    v.bytes(case, "signed_input", &signed_input);
    v.bytes(case, "signature", &message.veto.sig);
    v.bytes(case, "veto_wire", &wire(&message.veto));
    let frozen: PendingVetoMessage = decode_exact(&v.sealed(case, &wire(&message))).unwrap();

    let mut receiver = RosterView::genesis(parent.clone(), p.crypto()).unwrap();
    assert!(matches!(
        receiver.apply(proposal.clone(), now, p.crypto()).unwrap(),
        RosterChange::PendingRecovery { .. }
    ));
    receiver
        .apply_pending_veto(&frozen, now, p.crypto(), &mut VecSink::default())
        .unwrap();
    assert!(receiver.pending().is_none());
    assert_eq!(
        receiver.apply(proposal.clone(), now, p.crypto()),
        Err(CoreError::PendingVetoed)
    );

    // Wrong proposal: veto signed for P1 carried alongside a distinct recovery proposal P2.
    let mut rec_roster_2 = rec_roster;
    rec_roster_2.devices[0].added_at += 1;
    let proposal_2 = rec_roster_2
        .sign(&recovery_signer, SignerKind::Recovery)
        .unwrap();
    let wrong_prop = PendingVetoMessage {
        proposal: proposal_2,
        veto: message.veto.clone(),
    };
    let frozen_wrong_prop: PendingVetoMessage =
        decode_exact(&v.sealed("wrong_proposal", &wire(&wrong_prop))).unwrap();
    let mut v1 = RosterView::genesis(parent.clone(), p.crypto()).unwrap();
    v.error(
        "wrong_proposal",
        v1.apply_pending_veto(&frozen_wrong_prop, now, p.crypto(), &mut VecSink::default()),
        CoreError::RosterBadSignature,
    );

    // Wrong signer: validly signed by a key/device not listed in the parent roster.
    let outsider_input = pending_veto_input(labels::PENDING_VETO, &proposal_hash, outsider_device);
    let outsider_sig: [u8; 64] = recovery_signer
        .sign(&outsider_input)
        .unwrap()
        .try_into()
        .unwrap();
    let wrong_signer = PendingVetoMessage {
        proposal: proposal.clone(),
        veto: PendingVeto {
            proposal_hash,
            signer_device: outsider_device,
            sig: outsider_sig,
        },
    };
    let frozen_wrong_signer: PendingVetoMessage =
        decode_exact(&v.sealed("wrong_signer", &wire(&wrong_signer))).unwrap();
    let mut v2 = RosterView::genesis(parent.clone(), p.crypto()).unwrap();
    v.error(
        "wrong_signer",
        v2.apply_pending_veto(
            &frozen_wrong_signer,
            now,
            p.crypto(),
            &mut VecSink::default(),
        ),
        CoreError::RosterUnauthorisedSigner,
    );

    // Tamper: single-bit flip in the veto signature.
    let mut tampered = message.clone();
    tampered.veto.sig[0] ^= 1;
    let frozen_tampered: PendingVetoMessage =
        decode_exact(&v.sealed("signature_bit", &wire(&tampered))).unwrap();
    let mut v3 = RosterView::genesis(parent.clone(), p.crypto()).unwrap();
    v.error(
        "signature_bit",
        v3.apply_pending_veto(&frozen_tampered, now, p.crypto(), &mut VecSink::default()),
        CoreError::RosterBadSignature,
    );

    // Label separation: genuine signature by the authorised parent device under gotthard/v1/roster.
    let wrong_label_input = pending_veto_input(labels::ROSTER, &proposal_hash, device_a);
    let wrong_label_sig: [u8; 64] = id
        .signer
        .sign(&wrong_label_input)
        .unwrap()
        .try_into()
        .unwrap();
    p.crypto()
        .verify_signature(
            SignatureScheme::ED25519,
            &wrong_label_input,
            id.signer.public(),
            &wrong_label_sig,
        )
        .unwrap();
    let wrong_label_msg = PendingVetoMessage {
        proposal,
        veto: PendingVeto {
            proposal_hash,
            signer_device: device_a,
            sig: wrong_label_sig,
        },
    };
    v.bytes("wrong_label", "signed_input", &wrong_label_input);
    let frozen_wrong_label: PendingVetoMessage =
        decode_exact(&v.sealed("wrong_label", &wire(&wrong_label_msg))).unwrap();
    let mut v4 = RosterView::genesis(parent, p.crypto()).unwrap();
    v.error(
        "wrong_label",
        v4.apply_pending_veto(
            &frozen_wrong_label,
            now,
            p.crypto(),
            &mut VecSink::default(),
        ),
        CoreError::RosterBadSignature,
    );
}

#[path = "kat_support/chunked.rs"]
mod chunked;
#[path = "kat_support/heartbeat.rs"]
mod heartbeat_frame;
#[path = "kat_support/state.rs"]
mod state;

#[test]
fn state_store() {
    use gotthard_core::store::DeviceSnapshot;
    use tls_codec::Deserialize;
    // The library KAT separately rebuilds these inputs from a live account.
    Vectors::verify("state_store", |v| {
        let plaintext = unhex(&v.field("first_save", "plaintext", ""));
        let device = DeviceId(
            unhex(&v.field("first_save", "device", ""))
                .try_into()
                .unwrap(),
        );
        let sections = Vec::<(u16, Vec<u8>)>::tls_deserialize_exact(&plaintext).unwrap();
        state::envelope(v, device, &DeviceSnapshot::from_sections(sections));
        let p = SeededProvider::new("section_six");
        let account = unhex(&v.field("authored_index", "account", ""));
        let hash: [u8; 32] = unhex(&v.field("authored_index", "object_hash", ""))
            .try_into()
            .unwrap();
        let mut frontier = gotthard_core::frontier::FrontierAccumulator::default();
        frontier.append(hash, p.crypto()).unwrap();
        let mut bytes = 1u32.to_be_bytes().to_vec();
        bytes.extend(account);
        bytes.extend(device.0);
        bytes.extend(1u64.to_be_bytes());
        bytes.push(32);
        bytes.extend(frontier.root(p.crypto()).unwrap());
        v.bytes("authored_index", "section", &bytes);
    });
}

fn label_cases(v: &mut Vectors) {
    let p = SeededProvider::new("labels");
    let secret: [u8; 32] = p.draw();
    let sample_context: [u8; 16] = p.draw();
    v.bytes("inputs", "prk", &secret);
    v.bytes("inputs", "context", &sample_context);
    let context = [&PROTOCOL_VERSION.to_be_bytes()[..], &sample_context].concat();
    for &label in labels::ALL {
        let kdf_info = info(label, &context);
        let output = p
            .crypto()
            .hkdf_expand(GOTTHARD_SUITE.hash_algorithm(), &secret, &kdf_info, 16)
            .unwrap();
        v.bytes(label, "label", label.as_bytes());
        v.bytes(label, "info", &kdf_info);
        v.bytes(label, "okm", output.as_slice());
        v.text(label, "expect", "ok");
    }
    let new_space = SpaceId([0x33; 32]);
    let old = HistoryKey::from_bytes(SpaceId([0x11; 32]), 7, secret);
    use gotthard_core::history::bridge::{
        author_table_prefix, commitment_info, old_key_commitment, wrap_info,
    };
    v.bytes(
        "bridge",
        "commit_info",
        &commitment_info(old.space, old.epoch).unwrap(),
    );
    v.bytes(
        "bridge",
        "commitment",
        &old_key_commitment(&old, p.crypto()).unwrap(),
    );
    v.bytes(
        "bridge",
        "wrap_info",
        &wrap_info(new_space, old.space, old.epoch).unwrap(),
    );
    v.bytes("bridge", "authors_prefix", &author_table_prefix(2).unwrap());
    // A valid GCM ciphertext made with the wrong KDF domain must be refused by
    // the real item opener, even when every other byte including the AAD and author signature matches.
    let history = HistoryKey::from_bytes(SpaceId(p.draw()), 1, secret);
    let item = ItemId(p.draw());
    let id = Identity::new();
    let account = AccountId(p.draw());
    let device = DeviceId(p.draw());
    let author = AuthorRef {
        account,
        device,
        roster_version: 0,
    };
    let mut roster = RosterView::genesis(id.roster(&p, account, device), p.crypto()).unwrap();
    let membership = [SpaceMembershipInterval {
        space: history.space,
        account,
        first_epoch: history.epoch,
        last_epoch: history.epoch,
    }];
    let mut dir = SpaceAuthorDirectory {
        rosters: &mut roster,
        membership: &membership,
    };
    let now = TimeSample {
        wall_secs: 1_700_000_000,
        mono_secs: 1,
        boot_id: [1; 16],
    };
    let mut sink = VecSink::default();

    let mut sealed = seal_item(
        &history,
        item,
        1,
        ContentType::Mail,
        b"",
        &id.signer,
        author,
        &p,
    )
    .unwrap();
    let aad = wire(&sealed.header);
    let wrong_info = info(labels::HISTORY_WRAP, &aad);
    let key = p
        .crypto()
        .hkdf_expand(
            GOTTHARD_SUITE.hash_algorithm(),
            history.as_bytes(),
            &wrong_info,
            16,
        )
        .unwrap();
    let mut padded = [0u8; 256];
    padded[0] = 0x80;
    sealed.ct = p
        .crypto()
        .aead_encrypt(
            GOTTHARD_SUITE.aead_algorithm(),
            key.as_slice(),
            &padded,
            &sealed.nonce,
            &aad,
        )
        .unwrap();
    let ct_hash = ciphertext_hash(&sealed.nonce, &sealed.ct, p.crypto()).unwrap();
    sealed.author = sign_object(
        SignedKind::Item,
        &aad,
        ct_hash,
        &id.signer,
        author,
        p.crypto(),
    )
    .unwrap()
    .0;
    v.bytes("wrong_domain", "info", &wrong_info);
    let mut chain = HistoryChain::new();
    let space = history.space;
    chain.insert(history);
    let frozen = decode_exact(&v.sealed("wrong_domain", &wire(&sealed))).unwrap();
    v.error(
        "wrong_domain",
        open_item(
            &frozen,
            space,
            item,
            &chain,
            &mut dir.unmigrated_fixture(),
            now,
            p.crypto(),
            &mut sink,
        ),
        CoreError::ItemOpenFailed,
    );
}

#[test]
#[ignore = "GOT-49: defer vectors/archive_entry.json regeneration until openmls 0.10 bumps PROTOCOL_VERSION to 2"]
fn archive_entry() {
    Vectors::verify("archive_entry", archive_cases);
}

#[test]
fn recovery_code() {
    Vectors::verify("recovery_code", recovery_cases);
}

#[cfg(feature = "kat-gen")]
#[test]
#[ignore = "samples new HPKE randomness and replaces the frozen recovery vectors"]
fn resample_recovery_code() {
    Vectors::write("recovery_code", recovery_cases);
}

fn author_cases(v: &mut Vectors) {
    use gotthard_core::authorship::{
        encode_author_sig_input, object_hash, sign_object, verify_object, AuthorRef, AuthorSig,
        SignedKind,
    };
    use gotthard_core::VecSink;
    let p = SeededProvider::new("author_sig");
    let id = Identity::new();
    let account = AccountId(p.draw());
    let device = DeviceId(p.draw());
    let mut view = RosterView::genesis(id.roster(&p, account, device), p.crypto()).unwrap();
    let now = gotthard_testkit::sample(1_700_000_100);
    let author = AuthorRef {
        account,
        device,
        roster_version: 0,
    };
    let ct_hash: [u8; 32] = p.draw();
    v.bytes("inputs", "account_id", &account.0);
    v.bytes("inputs", "device_id", &device.0);
    v.bytes("inputs", "public_key", id.signer.public());
    v.bytes("inputs", "ct_hash", &ct_hash);
    for (case, kind) in [
        ("item", SignedKind::Item),
        ("chunked_object", SignedKind::ChunkedObject),
        ("history_wrap", SignedKind::HistoryWrap),
        ("archive_entry", SignedKind::ArchiveEntry),
        ("history_bridge", SignedKind::HistoryBridge),
    ] {
        let aad = format!("gotthard kat {case} aad");
        let input = encode_author_sig_input(kind, aad.as_bytes(), ct_hash, author).unwrap();
        let (sig, hash) = sign_object(
            kind,
            aad.as_bytes(),
            ct_hash,
            &id.signer,
            author,
            p.crypto(),
        )
        .unwrap();
        assert_eq!(
            hash,
            object_hash(kind, aad.as_bytes(), ct_hash, author, p.crypto()).unwrap()
        );
        v.text(case, "expect", "ok");
        v.bytes(case, "object_aad", aad.as_bytes());
        v.bytes(case, "signed_input", &input);
        v.bytes(case, "object_hash", &hash);
        v.bytes(case, "signature", &sig.sig);
        let frozen: AuthorSig = decode_exact(&v.sealed(case, &wire(&sig))).unwrap();
        verify_object(
            kind,
            aad.as_bytes(),
            ct_hash,
            &frozen,
            &mut view,
            now,
            p.crypto(),
            &mut VecSink::default(),
        )
        .unwrap();
        if kind == SignedKind::HistoryBridge {
            v.error(
                "bridge_as_wrap",
                verify_object(
                    SignedKind::HistoryWrap,
                    aad.as_bytes(),
                    ct_hash,
                    &frozen,
                    &mut view,
                    now,
                    p.crypto(),
                    &mut VecSink::default(),
                ),
                CoreError::AuthorSignatureInvalid,
            );
        }
        if kind == SignedKind::Item {
            let mut bad = frozen.clone();
            bad.sig[0] ^= 1;
            let bad: AuthorSig = decode_exact(&v.sealed("signature_bit", &wire(&bad))).unwrap();
            v.error(
                "signature_bit",
                verify_object(
                    kind,
                    aad.as_bytes(),
                    ct_hash,
                    &bad,
                    &mut view,
                    now,
                    p.crypto(),
                    &mut VecSink::default(),
                ),
                CoreError::AuthorSignatureInvalid,
            );
            // The same signature presented as another kind fails (kind is signed).
            v.error(
                "wrong_kind",
                verify_object(
                    SignedKind::HistoryWrap,
                    aad.as_bytes(),
                    ct_hash,
                    &frozen,
                    &mut view,
                    now,
                    p.crypto(),
                    &mut VecSink::default(),
                ),
                CoreError::AuthorSignatureInvalid,
            );
        }
    }
}

macro_rules! fixtures {
    ($($name:ident => $cases:path),+ $(,)?) => {
        $(#[test] fn $name() { Vectors::verify(stringify!($name), $cases); })+
        #[cfg(feature="kat-gen")]
        #[test] #[ignore = "explicitly replaces the reviewed vectors"]
        fn generate_vectors() {
            Vectors::write("archive_entry", archive_cases);
            $(Vectors::write(stringify!($name), $cases);)+
        }
    };
}
#[cfg(feature = "kat-gen")]
#[test]
#[ignore = "explicitly replaces the reviewed history wrap vectors"]
fn generate_history_wrap() {
    Vectors::write("history_wrap", history_cases);
}

#[cfg(feature = "kat-gen")]
#[test]
#[ignore = "explicitly replaces the C3 domain and author signature vectors"]
fn generate_history_bridge_domains() {
    Vectors::write("labels", label_cases);
    Vectors::write("author_sig", author_cases);
}

#[cfg(feature = "kat-gen")]
#[test]
#[ignore = "explicitly replaces the reviewed history bridge vectors"]
fn generate_history_bridge() {
    Vectors::write("history_bridge", history_bridge_cases);
}

#[path = "kat_support/bridge.rs"]
mod bridge_kat;

fn history_bridge_cases(v: &mut Vectors) {
    bridge_kat::cases(v);
    use author_table::{
        author_table_digest, author_table_spool_size, encode_author_page, AuthorTableEntry,
    };
    let p = SeededProvider::new("history_bridge");
    let entries = [
        AuthorTableEntry {
            account: AccountId([1; 32]),
            first_epoch: 0,
            last_epoch: 3,
        },
        AuthorTableEntry {
            account: AccountId([1; 32]),
            first_epoch: 5,
            last_epoch: 5,
        },
        AuthorTableEntry {
            account: AccountId([2; 32]),
            first_epoch: 2,
            last_epoch: 7,
        },
    ];
    let pages = [
        encode_author_page(0, &entries[..1]).unwrap(),
        encode_author_page(1, &entries[1..]).unwrap(),
    ];
    let mut spool = vec![0; author_table_spool_size(entries.len()).unwrap()];
    let digest = author_table_digest(&pages, 7, &mut spool, p.crypto()).unwrap();
    v.bytes("author_table", "page_0", &pages[0]);
    v.bytes("author_table", "page_1", &pages[1]);
    v.bytes("author_table", "hash", &digest);
    let empty = encode_author_page(0, &[]).unwrap();
    let digest = author_table_digest([&empty], 7, &mut spool, p.crypto()).unwrap();
    v.bytes("empty_author_table", "page_0", &empty);
    v.bytes("empty_author_table", "hash", &digest);
    for (case, ordinary, held) in [
        (
            "sorted",
            &[[1u8; 32], [3; 32], [7; 32]][..],
            &[[4u8; 32], [9; 32]][..],
        ),
        ("empty", &[][..], &[][..]),
    ] {
        for (name, hashes) in [("ordinary", ordinary), ("held", held)] {
            let manifest = gotthard_core::frontier::build(hashes, p.crypto()).unwrap();
            v.bytes(case, &format!("{name}_hashes"), hashes.as_flattened());
            v.bytes(case, &format!("{name}_root"), &manifest.root());
            v.bytes(
                case,
                &format!("{name}_count"),
                &manifest.count().to_be_bytes(),
            );
        }
    }
}

fixtures! {
    item_seal => item_cases, history_wrap => history_cases,
    history_bridge => history_bridge_cases, removal_manifest => removal_manifest_cases, roster_sign => roster_cases, pending_veto => pending_veto_cases, labels => label_cases,
    chunked_item => chunked::cases, heartbeat => heartbeat_frame::cases,
    author_sig => author_cases
}

#[test]
fn kat_files_cover_every_label() {
    use std::collections::BTreeSet;
    let source = include_str!("../src/labels.rs");
    let pattern =
        regex_lite::Regex::new(r#"(?m)^\s*pub\s+const\s+\w+\s*:\s*&str\s*=\s*"([^"]+)""#).unwrap();
    let defined: BTreeSet<_> = pattern
        .captures_iter(source)
        .map(|c| c[1].to_owned())
        .collect();
    assert_eq!(defined, labels::ALL.iter().map(|s| s.to_string()).collect());
    let records = Vectors::read("labels", true);
    let mut listed = BTreeSet::new();
    let mut exercised = BTreeSet::new();
    for ((case, field), value) in &records {
        if field == "label" {
            assert_eq!(unhex(value), case.as_bytes());
            listed.insert(case.clone());
        }
        if field == "info" && records.contains_key(&(case.clone(), "okm".into())) {
            use tls_codec::{Deserialize, VLBytes};
            let encoded = unhex(value);
            let mut bytes = encoded.as_slice();
            let domain = VLBytes::tls_deserialize(&mut bytes).unwrap();
            let label = std::str::from_utf8(domain.as_slice()).unwrap();
            assert_eq!(case, label);
            assert_eq!(u16::tls_deserialize(&mut bytes).unwrap(), PROTOCOL_VERSION);
            assert_eq!(bytes, unhex(&records[&("inputs".into(), "context".into())]));
            exercised.insert(label.to_owned());
        }
    }
    assert_eq!(listed, defined, "label missing from registry vectors");
    assert_eq!(exercised, defined, "label missing from KDF input vectors");
}

#[test]
fn provider_matches_published_answers() {
    let p = SeededProvider::new("published");
    let crypto = p.crypto();
    let alg = GOTTHARD_SUITE.hash_algorithm();
    let prk = crypto
        .hkdf_extract(alg, &unhex("000102030405060708090a0b0c"), &[0x0b; 22])
        .unwrap();
    assert_eq!(
        prk.as_slice(),
        unhex("077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5")
    );
    let okm = crypto
        .hkdf_expand(alg, prk.as_slice(), &unhex("f0f1f2f3f4f5f6f7f8f9"), 42)
        .unwrap();
    assert_eq!(
        okm.as_slice(),
        unhex(
            "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865"
        )
    );
    let aes = GOTTHARD_SUITE.aead_algorithm();
    let key = unhex("feffe9928665731c6d6a8f9467308308");
    let iv = unhex("cafebabefacedbaddecaf888");
    let tag = unhex("3247184b3c4f69a44dbcd22887bbb418");
    assert_eq!(crypto.aead_encrypt(aes, &key, &[], &iv, &[]).unwrap(), tag);
    assert!(crypto
        .aead_decrypt(aes, &key, &tag, &iv, &[])
        .unwrap()
        .is_empty());
}
