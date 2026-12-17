//! Byte-level interoperability checks. Normal runs only read the reviewed fixtures.
mod kat_support;
use gotthard_core::{
    authorship::{
        ciphertext_hash, sign_object, AuthorRef, SignedKind, SpaceAuthorDirectory,
        SpaceMembershipInterval,
    },
    decode_exact,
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
    use gotthard_core::authorship::{ciphertext_hash, verify_object, SignedKind};
    use gotthard_core::roster::RosterView;

    // The library KAT (`account_capture::archive_entry_capture`) rebuilds and opens these
    // entries from a live `Account` using the published RFC 8032 device key. Here the
    // integration target independently checks the frozen wire fields, AAD/info encoding,
    // authorship signature verification, and AEAD tamper rejection.
    let p = SeededProvider::new("archive_entry");
    let id = AccountId(p.draw());
    let space = SpaceId(p.draw());
    let space_key = HistoryKey::from_bytes(space, 17, p.draw());
    let account_secret: [u8; 32] = p.draw();
    let group_info = b"archive fixture group info";
    let setup = SeededProvider::new("archive_account_setup");
    let device_id = DeviceId(setup.draw());
    let identity = Identity::new();
    let epoch = 0u64;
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
    v.bytes(case, "author_public_key", identity.signer.public());

    let frozen: ArchiveEntry = decode_exact(&unhex(&v.field(case, "wire", ""))).unwrap();
    assert_eq!(frozen.version_tag, PROTOCOL_VERSION);
    assert_eq!(
        (frozen.space, frozen.space_epoch, frozen.account_epoch),
        (space, space_key.epoch, epoch)
    );
    v.bytes(case, "nonce", &frozen.nonce);
    v.bytes(case, "author_signature", &wire(&frozen.author));

    let now = gotthard_testkit::sample(1_700_000_000);
    let mut roster = RosterView::genesis(identity.roster(&p, id, device_id), p.crypto()).unwrap();
    let mut sink = gotthard_core::VecSink::default();
    let ct_hash = ciphertext_hash(&frozen.nonce, &frozen.ct, p.crypto()).unwrap();
    verify_object(
        SignedKind::ArchiveEntry,
        &aad,
        ct_hash,
        &frozen.author,
        &mut roster,
        now,
        p.crypto(),
        &mut sink,
    )
    .unwrap();

    let k_arch = p
        .crypto()
        .hkdf_expand(
            GOTTHARD_SUITE.hash_algorithm(),
            &account_secret,
            &info(labels::ACCOUNT_ARCHIVE, &aad),
            GOTTHARD_SUITE.aead_key_length(),
        )
        .unwrap();
    let opened_pt = p
        .crypto()
        .aead_decrypt(
            GOTTHARD_SUITE.aead_algorithm(),
            k_arch.as_slice(),
            &frozen.ct,
            &frozen.nonce,
            &aad,
        )
        .unwrap();
    let expected_pt = [
        space.0.as_slice(),
        &space_key.epoch.to_be_bytes(),
        space_key.as_bytes(),
        &wire(&VLByteSlice(group_info)),
    ]
    .concat();
    assert_eq!(opened_pt, expected_pt);

    // Construct the successor transcript independently of the production encoder.
    // Only the AAD and signature gain the raw group suffix. HKDF keeps the base.
    let successor = SeededProvider::new("successor_archive");
    let group = SpaceId(successor.draw());
    let secret: [u8; 32] = successor.draw();
    let base = [
        &PROTOCOL_VERSION.to_be_bytes()[..],
        &id.0,
        &1u64.to_be_bytes(),
        &space.0,
        &space_key.epoch.to_be_bytes(),
    ]
    .concat();
    let bound = [base.as_slice(), &group.0].concat();
    let context = info(labels::ACCOUNT_ARCHIVE, &base);
    let case = "successor";
    v.text(case, "expect", "ok");
    v.bytes(case, "account_group", &group.0);
    v.bytes(case, "account_key", &secret);
    v.bytes(case, "info", &context);
    v.bytes(case, "aad", &bound);
    let entry: ArchiveEntry = decode_exact(&unhex(&v.field(case, "wire", ""))).unwrap();
    assert_eq!(entry.version_tag, PROTOCOL_VERSION);
    assert_eq!(
        (entry.space, entry.space_epoch, entry.account_epoch),
        (space, space_key.epoch, 1)
    );
    let digest = ciphertext_hash(&entry.nonce, &entry.ct, p.crypto()).unwrap();
    for (transcript, expected) in [
        (&bound, Ok(())),
        (&base, Err(CoreError::AuthorSignatureInvalid)),
    ] {
        assert_eq!(
            verify_object(
                SignedKind::ArchiveEntry,
                transcript,
                digest,
                &entry.author,
                &mut roster,
                now,
                p.crypto(),
                &mut sink,
            )
            .map(|_| ()),
            expected
        );
    }
    let key = p
        .crypto()
        .hkdf_expand(
            GOTTHARD_SUITE.hash_algorithm(),
            &secret,
            &context,
            GOTTHARD_SUITE.aead_key_length(),
        )
        .unwrap();
    let opened = p
        .crypto()
        .aead_decrypt(
            GOTTHARD_SUITE.aead_algorithm(),
            key.as_slice(),
            &entry.ct,
            &entry.nonce,
            &bound,
        )
        .unwrap();
    assert_eq!(opened, expected_pt);

    // Tampering ciphertext fails verify-before-decrypt with AuthorSignatureInvalid.
    let wrong: ArchiveEntry = decode_exact(&unhex(&v.field("ciphertext_bit", "wire", ""))).unwrap();
    assert_eq!(
        verify_object(
            SignedKind::ArchiveEntry,
            &aad,
            ciphertext_hash(&wrong.nonce, &wrong.ct, p.crypto()).unwrap(),
            &wrong.author,
            &mut roster,
            now,
            p.crypto(),
            &mut sink,
        ),
        Err(CoreError::AuthorSignatureInvalid)
    );
    v.text("ciphertext_bit", "expect", "error");
    v.text("ciphertext_bit", "error", "AuthorSignatureInvalid");

    // Re-signed tampered ciphertext passes authorship and fails AEAD decryption.
    let auth_corrupt: ArchiveEntry =
        decode_exact(&unhex(&v.field("authenticated_ciphertext_bit", "wire", ""))).unwrap();
    verify_object(
        SignedKind::ArchiveEntry,
        &aad,
        ciphertext_hash(&auth_corrupt.nonce, &auth_corrupt.ct, p.crypto()).unwrap(),
        &auth_corrupt.author,
        &mut roster,
        now,
        p.crypto(),
        &mut sink,
    )
    .unwrap();
    assert!(p
        .crypto()
        .aead_decrypt(
            GOTTHARD_SUITE.aead_algorithm(),
            k_arch.as_slice(),
            &auth_corrupt.ct,
            &auth_corrupt.nonce,
            &aad,
        )
        .is_err());
    v.text("authenticated_ciphertext_bit", "expect", "error");
    v.text(
        "authenticated_ciphertext_bit",
        "error",
        "HistoryWrapInvalid",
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

    // GOT-42 G4: a tenant signer with its policy, and a tenant-signed n+1 applied at once.
    use gotthard_core::roster::{
        RecoverySigner, RecoverySignerKind, TenantAccountAccess, TenantHistoryRelease,
        TenantRecoveryPolicy,
    };
    // RFC 8032 test SHA(abc): a public seed, so the vector is reproducible.
    let tenant_seed: [u8; 32] =
        unhex("833fe62409237b9d62ec77587520911e9a759cec1d19755b7da901b96dca3d42")
            .try_into()
            .unwrap();
    let tenant_pk = unhex("ec172b93ad5e563bf4932c70e1245034c35467ef2efd4d64ebf819683467e2bf");
    let tenant_code = gotthard_core::RecoveryCode::parse(
        &kat_support::identity::reference_printable(&tenant_seed, p.crypto()),
        p.crypto(),
    )
    .unwrap();
    let tenant = tenant_code.bind(&tenant_pk, p.crypto()).unwrap();
    let mut base = signed.roster.clone();
    base.recovery_signers.push(RecoverySigner {
        kind: RecoverySignerKind::TenantRecovery,
        signature_key: tenant_pk,
        threshold: 1,
        tenant_policy: Some(TenantRecoveryPolicy {
            admin_set_version: 0,
            admin_set_hash: [0; 32],
            account_access: TenantAccountAccess::Immediate,
            history: TenantHistoryRelease::TwoAdminsImmediate,
        }),
    });
    base.tenant_seal_key = Some(
        tenant_code
            .seal_keypair(base.account, p.crypto())
            .unwrap()
            .public,
    );
    let parent = base.clone().sign(&id.signer, SignerKind::Device).unwrap();
    let mut next = base;
    next.version = 1;
    next.prev = parent.hash(p.crypto()).unwrap();
    next.devices = vec![RosterEntry {
        device: DeviceId(p.draw()),
        signature_key: unhex("fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025"),
        added_at: 1700000000,
    }];
    // T6: each dropped parent device carries an unsealed removal seal, sorted by device.
    let mut seals: Vec<_> = parent
        .roster
        .devices
        .iter()
        .map(gotthard_core::roster::RemovalSeal::unsealed)
        .collect();
    seals.sort_by_key(|s| s.device);
    next.removals = seals;
    let recovery = next.sign(&tenant, SignerKind::Recovery).unwrap();
    let case = "tenant_immediate";
    v.text(case, "expect", "ok");
    v.bytes(case, "parent", &wire(&parent));
    v.bytes(case, "signed_input", &roster_input(&recovery));
    v.bytes(case, "signature", &recovery.signature);
    let child = decode_exact(&v.sealed(case, &wire(&recovery))).unwrap();
    let mut peer = RosterView::genesis(parent, p.crypto()).unwrap();
    assert_eq!(
        peer.apply(child, gotthard_testkit::sample(1700000000), p.crypto()),
        Ok(RosterChange::Applied)
    );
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
            $(Vectors::write(stringify!($name), $cases);)+
        }
    };
}
/// GOT-42 T11: business admin approvals (spec/03, `gotthard/v1/admin-approval`).
fn admin_approval_cases(v: &mut Vectors) {
    use gotthard_core::roster::{
        AdminApproval, SignedTenantAdminSet, TenantAdmin, TenantAdminSet, ADMIN_SET_TAG,
    };

    let p = SeededProvider::new("admin_approval");
    let id = Identity::new();
    let account = AccountId(p.draw());
    let roster_hash: [u8; 32] = p.draw();
    let admin_1 = AccountId(p.draw());
    let admin_2 = AccountId(p.draw());
    let device_1 = DeviceId(p.draw());
    let device_2 = DeviceId(p.draw());
    // Admin 2 signs with the RFC 8032 test SHA(abc) key: a public seed, so it reproduces.
    let seed_2: [u8; 32] =
        unhex("833fe62409237b9d62ec77587520911e9a759cec1d19755b7da901b96dca3d42")
            .try_into()
            .unwrap();
    let pk_2 = unhex("ec172b93ad5e563bf4932c70e1245034c35467ef2efd4d64ebf819683467e2bf");
    let key_2 = gotthard_core::RecoveryCode::parse(
        &kat_support::identity::reference_printable(&seed_2, p.crypto()),
        p.crypto(),
    )
    .unwrap()
    .bind(&pk_2, p.crypto())
    .unwrap();
    let set = TenantAdminSet {
        version: 7,
        admins: vec![
            TenantAdmin {
                account: admin_1,
                device: device_1,
                signature_key: id.signer.public().to_vec(),
            },
            TenantAdmin {
                account: admin_2,
                device: device_2,
                signature_key: pk_2.clone(),
            },
        ],
    };

    // The admin set, signed by the tenant recovery key (here the reference recovery signer).
    let tenant = id.code.bind(&unhex(RECOVERY_PUBLIC), p.crypto()).unwrap();
    let signed_set = SignedTenantAdminSet::sign(set.clone(), &tenant).unwrap();
    let mut set_input = Vec::new();
    tls_codec::VLByteSlice(labels::ADMIN_APPROVAL.as_bytes())
        .tls_serialize(&mut set_input)
        .unwrap();
    set_input.push(ADMIN_SET_TAG);
    set_input.extend_from_slice(&PROTOCOL_VERSION.to_be_bytes());
    set.tls_serialize(&mut set_input).unwrap();
    let case = "admin_set";
    v.text(case, "expect", "ok");
    v.bytes(case, "tenant_public_key", tenant.public());
    v.bytes(case, "signed_input", &set_input);
    v.bytes(case, "signature", &signed_set.signature);
    // The value a device-signed roster's tenant policy names (T11b r1, I1).
    v.bytes(case, "set_hash", &set.hash(p.crypto()).unwrap());
    let frozen_set: SignedTenantAdminSet =
        decode_exact(&v.sealed(case, &wire(&signed_set))).unwrap();
    assert_eq!(frozen_set, signed_set);
    assert_eq!(
        frozen_set.verify(&unhex(RECOVERY_PUBLIC), p.crypto()),
        Ok(&set)
    );
    let mut forged = signed_set.clone();
    forged.set.version += 1;
    v.error(
        "admin_set_edited",
        forged.verify(&unhex(RECOVERY_PUBLIC), p.crypto()),
        CoreError::RosterBadSignature,
    );
    let mut twice = signed_set.clone();
    twice.set.admins[1] = twice.set.admins[0].clone();
    v.error(
        "admin_listed_twice",
        decode_exact::<SignedTenantAdminSet>(&wire(&twice)),
        CoreError::Codec,
    );

    let approval =
        AdminApproval::sign(account, roster_hash, 7, admin_1, device_1, &id.signer).unwrap();
    let mut signed_input = Vec::new();
    tls_codec::VLByteSlice(labels::ADMIN_APPROVAL.as_bytes())
        .tls_serialize(&mut signed_input)
        .unwrap();
    approval.tbs.tls_serialize(&mut signed_input).unwrap();
    let case = "approval";
    v.text(case, "expect", "ok");
    v.bytes(case, "signing_seed", id.signing_seed.as_slice());
    v.bytes(case, "public_key", id.signer.public());
    v.bytes(case, "account_id", &account.0);
    v.bytes(case, "roster_hash", &roster_hash);
    v.text(case, "admin_set_version", "7");
    v.bytes(case, "admin_account", &admin_1.0);
    v.bytes(case, "admin_device", &device_1.0);
    v.bytes(case, "signed_input", &signed_input);
    v.bytes(case, "signature", &approval.signature);
    let frozen: AdminApproval = decode_exact(&v.sealed(case, &wire(&approval))).unwrap();
    assert_eq!(
        frozen.verify(account, roster_hash, &set, p.crypto()),
        Ok(admin_1)
    );

    let second = AdminApproval::sign(account, roster_hash, 7, admin_2, device_2, &key_2).unwrap();
    let case = "second_admin";
    v.text(case, "expect", "ok");
    v.bytes(case, "signing_seed", &seed_2);
    v.bytes(case, "public_key", &pk_2);
    let frozen_2: AdminApproval = decode_exact(&v.sealed(case, &wire(&second))).unwrap();
    assert_eq!(
        frozen_2.verify(account, roster_hash, &set, p.crypto()),
        Ok(admin_2)
    );

    v.error(
        "wrong_roster_hash",
        frozen.verify(account, [0; 32], &set, p.crypto()),
        CoreError::RecoveryKeyMismatch,
    );
    let mut stale = set.clone();
    stale.version = 8;
    v.error(
        "stale_admin_set",
        frozen.verify(account, roster_hash, &stale, p.crypto()),
        CoreError::RosterUnauthorisedSigner,
    );
    // Admin 1's device entry claimed with admin 2's signature.
    let mut swapped = frozen.clone();
    swapped.signature = frozen_2.signature.clone();
    v.error(
        "wrong_signer",
        swapped.verify(account, roster_hash, &set, p.crypto()),
        CoreError::RosterBadSignature,
    );
}

/// S0b T3: tenant-signed recovery policy (spec/03, `gotthard/v1/tenant-policy`).
fn tenant_policy_cases(v: &mut Vectors) {
    use gotthard_core::{
        roster::{
            SignedTenantPolicy, TenantAccountAccess, TenantHistoryRelease, TenantRecoveryPolicy,
        },
        TenantId,
    };

    let p = SeededProvider::new("tenant_policy");
    let id = Identity::new();
    let key = unhex(RECOVERY_PUBLIC);
    let tenant_key = id.code.bind(&key, p.crypto()).unwrap();
    let tenant = TenantId(p.draw());
    let policy = TenantRecoveryPolicy {
        account_access: TenantAccountAccess::Immediate,
        history: TenantHistoryRelease::TwoAdminsImmediate,
        admin_set_version: 7,
        admin_set_hash: p.draw(),
    };
    let signed = SignedTenantPolicy::sign(tenant, 1, policy, &tenant_key).unwrap();
    let mut signed_input = Vec::new();
    tls_codec::VLByteSlice(labels::TENANT_POLICY.as_bytes())
        .tls_serialize(&mut signed_input)
        .unwrap();
    signed_input.extend_from_slice(&PROTOCOL_VERSION.to_be_bytes());
    signed_input.extend_from_slice(&tenant.0);
    signed_input.extend_from_slice(&1u64.to_be_bytes());
    policy.tls_serialize(&mut signed_input).unwrap();
    let case = "policy";
    v.text(case, "expect", "ok");
    v.bytes(case, "tenant_public_key", &key);
    v.bytes(case, "tenant_id", &tenant.0);
    v.text(case, "policy_version", "1");
    v.bytes(case, "signed_input", &signed_input);
    v.bytes(case, "signature", &signed.signature);
    v.bytes(case, "policy_hash", &signed.hash(p.crypto()).unwrap());
    let frozen: SignedTenantPolicy = decode_exact(&v.sealed(case, &wire(&signed))).unwrap();
    assert_eq!(frozen.verify(&key, p.crypto()), Ok(&policy));

    let mut newer = frozen.clone();
    newer.policy_version = 2;
    v.error(
        "version_edited",
        newer.verify(&key, p.crypto()),
        CoreError::RosterBadSignature,
    );
    let mut other = frozen.clone();
    other.tenant = TenantId([0; 32]);
    v.error(
        "other_tenant",
        other.verify(&key, p.crypto()),
        CoreError::RosterBadSignature,
    );
    let mut zero = wire(&signed);
    zero[32..40].fill(0);
    v.error(
        "version_zero",
        decode_exact::<SignedTenantPolicy>(&zero),
        CoreError::Codec,
    );
}

/// Space permissions T1: canonical `0xF0A2 SpacePolicy` TLS encoding, hash,
/// unknown-bit preservation, and negative malformed/over-limit cases (`spec/01`).
fn space_policy_cases(v: &mut Vectors) {
    use gotthard_core::{
        permissions::{
            content_kind, Assignment, ContentOp, ContentOps, ContentRule, GroupCaps, RoleDef,
            SpacePolicy, Subject, TenantAnchor, ROLE_ADMIN,
        },
        MAX_ROLES,
    };

    let p = SeededProvider::new("space_policy");
    let id = Identity::new();
    let owner = AccountId(p.draw());
    let admin = AccountId(p.draw());
    let agent = DeviceId(p.draw());
    let tenant_id: [u8; 32] = p.draw();
    let tenant_pub = id.signer.public().to_vec();

    v.bytes("inputs", "owner", &owner.0);
    v.bytes("inputs", "admin", &admin.0);
    v.bytes("inputs", "agent", &agent.0);
    v.bytes("inputs", "tenant_id", &tenant_id);
    v.bytes("inputs", "tenant_public_key", &tenant_pub);

    // 1. Genesis family space (members_manage = true, tenant = None).
    let family = SpacePolicy::genesis(owner, true, None).unwrap();
    let family_wire = wire(&family);
    let family_hash = family.hash(p.crypto()).unwrap();
    v.text("genesis_family", "expect", "ok");
    v.bytes("genesis_family", "policy_hash", &family_hash);
    let frozen_family = SpacePolicy::decode(&v.sealed("genesis_family", &family_wire)).unwrap();
    assert_eq!(frozen_family, family);
    assert_eq!(frozen_family.hash(p.crypto()).unwrap(), family_hash);

    // 2. Genesis business space (members_manage = false, tenant = Some(anchor)).
    let business = SpacePolicy::genesis(
        owner,
        false,
        Some(TenantAnchor {
            tenant_id,
            signature_key: tenant_pub,
        }),
    )
    .unwrap();
    let biz_wire = wire(&business);
    let biz_hash = business.hash(p.crypto()).unwrap();
    v.text("genesis_business", "expect", "ok");
    v.bytes("genesis_business", "policy_hash", &biz_hash);
    let frozen_biz = SpacePolicy::decode(&v.sealed("genesis_business", &biz_wire)).unwrap();
    assert_eq!(frozen_biz, business);
    assert_eq!(frozen_biz.hash(p.crypto()).unwrap(), biz_hash);

    // 3. Custom role + agent assignment + unknown GroupCaps/ContentOps bits and unknown kind.
    let mut custom = business.clone();
    custom.policy_seq = 1;
    custom.roles.push(RoleDef {
        role_id: 10,
        name: b"future-bot".to_vec(),
        group_caps: GroupCaps::SHARE_OUTSIDE | GroupCaps::from_bits(1 << 40),
        content: vec![
            ContentRule {
                kind: content_kind(ContentType::Mail).to_vec(),
                ops: ContentOps::ANNOTATE | ContentOps::from_bits(1 << 7),
            },
            ContentRule {
                kind: b"x-future-kind".to_vec(),
                ops: ContentOps::CREATE,
            },
        ],
    });
    custom.assignments.push(Assignment {
        subject: Subject::Account(admin),
        role_id: ROLE_ADMIN,
        expires_at: None,
        since_policy_seq: None,
    });
    custom.assignments.push(Assignment {
        subject: Subject::AgentDevice(agent),
        role_id: 10,
        expires_at: Some(1_800_000_000),
        since_policy_seq: None,
    });
    custom.validate().unwrap();
    let custom_wire = wire(&custom);
    let custom_hash = custom.hash(p.crypto()).unwrap();
    v.text("custom_role_unknown_bits", "expect", "ok");
    v.bytes("custom_role_unknown_bits", "policy_hash", &custom_hash);
    let frozen_custom =
        SpacePolicy::decode(&v.sealed("custom_role_unknown_bits", &custom_wire)).unwrap();
    assert_eq!(frozen_custom, custom);
    assert_eq!(wire(&frozen_custom), custom_wire);
    assert!(!frozen_custom
        .effective_caps(&Subject::AgentDevice(agent))
        .has(GroupCaps::from_bits(1 << 40)));
    assert!(frozen_custom.allows_content(
        &Subject::AgentDevice(agent),
        &content_kind(ContentType::Mail),
        ContentOp::Annotate,
        false
    ));
    assert!(!frozen_custom.allows_content(
        &Subject::AgentDevice(agent),
        b"x-future-kind",
        ContentOp::Create,
        true
    ));

    // 4. Negative: trailing byte rejected as Codec.
    let mut trailing = family_wire.clone();
    trailing.push(0x00);
    let trailing_wire = v.sealed("trailing_byte", &trailing);
    v.error(
        "trailing_byte",
        decode_exact::<SpacePolicy>(&trailing_wire),
        CoreError::Codec,
    );

    // 5. Negative: invalid boolean byte (members_manage = 2) rejected as Codec.
    let mut bad_bool = family_wire.clone();
    let len = bad_bool.len();
    bad_bool[len - 4] = 2;
    let bad_bool_wire = v.sealed("invalid_bool", &bad_bool);
    v.error(
        "invalid_bool",
        decode_exact::<SpacePolicy>(&bad_bool_wire),
        CoreError::Codec,
    );

    // 6. Negative: MAX_ROLES + 1 roles rejected on decode as LimitExceeded.
    let mut over_roles = family.clone();
    for id in 5..=((MAX_ROLES as u16) + 1) {
        over_roles.roles.push(RoleDef {
            role_id: id,
            name: format!("r{id}").into_bytes(),
            group_caps: GroupCaps::EMPTY,
            content: Vec::new(),
        });
    }
    let over_roles_wire = v.sealed("too_many_roles", &wire(&over_roles));
    v.error(
        "too_many_roles",
        decode_exact::<SpacePolicy>(&over_roles_wire),
        CoreError::LimitExceeded { what: "TLS vector" },
    );
}

#[cfg(feature = "kat-gen")]
#[test]
#[ignore = "explicitly replaces the reviewed space_policy vectors"]
fn generate_space_policy() {
    Vectors::write("space_policy", space_policy_cases);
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

/// S0b T6a: directory-log `EpochRoot` leaf encoding (73 bytes) and RFC 6962 leaf hash.
/// Shared byte-for-byte with T12b Go code (`spec/08-key-transparency.md`).
fn kt_epoch_root_cases(v: &mut Vectors) {
    use gotthard_core::kt::{EpochRoot, EPOCH_ROOT_LEN};

    let p = SeededProvider::new("kt_epoch_root");
    let leaf = EpochRoot {
        akd_epoch: 7,
        root: [0x11; 32],
        logged_at: 1_765_843_200,
    };
    let wire_bytes = leaf.encode();
    assert_eq!(wire_bytes.len(), EPOCH_ROOT_LEN);
    let leaf_hash = leaf.leaf_hash(p.crypto()).unwrap();
    assert_eq!(
        leaf_hash.as_slice(),
        unhex("ddb9f98b9505db22c84bdf4209fbf2754f4fe5858501b52d20617a4bf2725f8b").as_slice()
    );

    v.text("worked_example", "expect", "ok");
    v.bytes("worked_example", "prefix", labels::KT_EPOCH_ROOT.as_bytes());
    v.bytes("worked_example", "akd_epoch", &leaf.akd_epoch.to_be_bytes());
    v.bytes("worked_example", "root", &leaf.root);
    v.bytes("worked_example", "logged_at", &leaf.logged_at.to_be_bytes());
    v.bytes("worked_example", "leaf_hash", &leaf_hash);
    let frozen = EpochRoot::decode(&v.sealed("worked_example", &wire_bytes)).unwrap();
    assert_eq!(frozen, leaf);
    assert_eq!(frozen.leaf_hash(p.crypto()).unwrap(), leaf_hash);

    // Negative: 72 bytes (truncated), 74 bytes (trailing byte), and wrong prefix -> Codec.
    let short_wire = v.sealed("truncated_72", &wire_bytes[..72]);
    v.error(
        "truncated_72",
        EpochRoot::decode(&short_wire),
        CoreError::Codec,
    );

    let mut long = wire_bytes.to_vec();
    long.push(0x00);
    let long_wire = v.sealed("trailing_74", &long);
    v.error(
        "trailing_74",
        EpochRoot::decode(&long_wire),
        CoreError::Codec,
    );

    let mut bad_prefix = wire_bytes;
    bad_prefix[0] ^= 0x01;
    let bad_prefix_wire = v.sealed("wrong_prefix", &bad_prefix);
    v.error(
        "wrong_prefix",
        EpochRoot::decode(&bad_prefix_wire),
        CoreError::Codec,
    );
}

/// S0b T5: key log entries of an account and a tenant, a seal anchor and a retired label
/// (spec/08 "Entries"). The second account entry follows the first.
fn kt_entry_cases(v: &mut Vectors) {
    use gotthard_core::{
        kt::{
            check_kt_history, check_kt_tenant_successor, AccountKtValue, InstalledKt, KtEntry,
            KtTombstone, KtTransition, SealAnchor, TenantKtValue, KT_DIRECTORY_ORIGIN as LOG,
            KT_ENTRY_VERSION,
        },
        roster::{
            SignedTenantPolicy, TenantAccountAccess, TenantEnrolmentAnchor, TenantHistoryRelease,
            TenantRecoveryPolicy,
        },
        TenantId,
    };
    use openmls_traits::signatures::Signer;

    let p = SeededProvider::new("kt_entry");
    let id = Identity::new();
    let crypto = p.crypto();
    let domain = |label: &str| {
        let mut bytes = Vec::new();
        tls_codec::VLByteSlice(label.as_bytes())
            .tls_serialize(&mut bytes)
            .unwrap();
        bytes.extend_from_slice(&PROTOCOL_VERSION.to_be_bytes());
        bytes.extend_from_slice(&KT_ENTRY_VERSION.to_be_bytes());
        tls_codec::VLByteSlice(LOG.as_bytes())
            .tls_serialize(&mut bytes)
            .unwrap();
        bytes
    };

    let (account, device) = (AccountId(p.draw()), DeviceId(p.draw()));
    let genesis = id.roster(&p, account, device);
    let first = AccountKtValue {
        kt_seq: 1,
        roster_version: 0,
        roster_hash: genesis.hash(crypto).unwrap(),
        installed: InstalledKt {
            kt_seq: 1,
            from_set_seq: None,
        },
        pending: None,
        anchors: Vec::new(),
        transition: KtTransition::Genesis,
    };
    let case = "account_first";
    v.text(case, "expect", "ok");
    v.bytes(case, "account_id", &account.0);
    v.bytes(case, "label", &gotthard_core::kt::kt_label(account, 0));
    v.text(case, "log", LOG);
    v.bytes(case, "roster", &wire(&genesis));
    let bytes = KtEntry::Account(first.clone()).encode().unwrap();
    let frozen = v.sealed(case, &bytes);
    assert_eq!(
        KtEntry::decode(&frozen),
        Ok(KtEntry::Account(first.clone()))
    );

    let mut anchor = SealAnchor {
        device,
        account_group: SpaceId(p.draw()),
        account_epoch: 5,
        group_info_hash: p.draw(),
        history_seal_hash: p.draw(),
        predecessor: None,
        replaces: 0,
        after_epoch: 8,
        after_root: [9; 32],
        kt_seq: 2,
        signature: [0; 64],
    };
    let mut signed_input = domain(labels::SEAL_ANCHOR);
    signed_input.extend_from_slice(&account.0);
    let unsigned = wire(&anchor);
    // `kt_seq` (8 bytes) and the signature itself aren't signed.
    signed_input.extend_from_slice(&unsigned[..unsigned.len() - 8 - 64]);
    anchor.signature = id.signer.sign(&signed_input).unwrap().try_into().unwrap();
    assert_eq!(
        anchor.verify(LOG, account, id.signer.public(), crypto),
        Ok(())
    );
    let second = AccountKtValue {
        kt_seq: 2,
        anchors: vec![anchor.clone()],
        transition: KtTransition::AnchorPublished,
        ..first.clone()
    };
    let case = "account_anchor";
    v.text(case, "expect", "ok");
    v.bytes(case, "public_key", id.signer.public());
    v.bytes(case, "signed_input", &signed_input);
    v.bytes(case, "signature", &anchor.signature);
    let frozen = v.sealed(case, &KtEntry::Account(second.clone()).encode().unwrap());
    assert_eq!(
        KtEntry::decode(&frozen),
        Ok(KtEntry::Account(second.clone()))
    );
    let history = [first.clone(), second.clone()];
    let chain = [genesis];
    assert_eq!(
        check_kt_history(LOG, account, &history, &chain, crypto),
        Ok(())
    );
    let mut skipped = second.clone();
    skipped.kt_seq = 3;
    v.error(
        "account_skipped_entry",
        check_kt_history(LOG, account, &[first, skipped], &chain, crypto),
        CoreError::KtRollback,
    );
    let mut forged = anchor;
    forged.group_info_hash[0] ^= 1;
    v.error(
        "anchor_edited",
        forged.verify(LOG, account, id.signer.public(), crypto),
        CoreError::KtAnchorInvalid,
    );

    let other_log = second.anchors[0].verify(
        "other.example/kt-dir/v1",
        account,
        id.signer.public(),
        crypto,
    );
    v.error(
        "anchor_in_another_log",
        other_log,
        CoreError::KtAnchorInvalid,
    );

    let key = unhex(RECOVERY_PUBLIC);
    let tenant_key = id.code.bind(&key, crypto).unwrap();
    let tenant = TenantId(p.draw());
    let policy = TenantRecoveryPolicy {
        account_access: TenantAccountAccess::Immediate,
        history: TenantHistoryRelease::TwoAdminsImmediate,
        admin_set_version: 7,
        admin_set_hash: p.draw(),
    };
    let policy = SignedTenantPolicy::sign(tenant, 1, policy, &tenant_key).unwrap();
    let keys = TenantEnrolmentAnchor::new(tenant, key.clone(), vec![2; 1216]).unwrap();
    let value = TenantKtValue::sign(LOG, &keys, 1, &policy, &tenant_key, crypto).unwrap();
    let mut signed_input = domain(labels::KT_TENANT_PUBLISH);
    let body = wire(&value);
    signed_input.extend_from_slice(&body[..body.len() - 64]);
    let case = "tenant";
    v.text(case, "expect", "ok");
    v.bytes(case, "public_key", &key);
    v.bytes(
        case,
        "label",
        &gotthard_core::kt::kt_label_tenant(tenant, 0),
    );
    v.bytes(case, "signed_input", &signed_input);
    v.bytes(case, "signature", &value.signature);
    let frozen = v.sealed(case, &KtEntry::Tenant(value.clone()).encode().unwrap());
    assert_eq!(KtEntry::decode(&frozen), Ok(KtEntry::Tenant(value.clone())));
    let sig = tenant_key.sign(&signed_input).unwrap();
    assert_eq!(sig, value.signature);
    assert_eq!(check_kt_tenant_successor(LOG, None, &value, crypto), Ok(()));
    let mut edited = value.clone();
    edited.policy_hash[0] ^= 1;
    v.error(
        "tenant_edited",
        check_kt_tenant_successor(LOG, None, &edited, crypto),
        CoreError::TenantSignatureInvalid,
    );

    let retired = KtTombstone::for_tenant(LOG, 0, &value, &tenant_key).unwrap();
    let mut signed_input = domain(labels::KT_RETIRE);
    signed_input.extend_from_slice(&gotthard_core::kt::kt_label_tenant(tenant, 0));
    let body = wire(&retired);
    signed_input.extend_from_slice(&body[..body.len() - 64]);
    let case = "retired";
    v.text(case, "expect", "ok");
    v.bytes(case, "signed_input", &signed_input);
    v.bytes(case, "signature", &retired.signature);
    let frozen = v.sealed(case, &KtEntry::Retired(retired.clone()).encode().unwrap());
    assert_eq!(
        KtEntry::decode(&frozen),
        Ok(KtEntry::Retired(retired.clone()))
    );
    let sig = tenant_key.sign(&signed_input).unwrap();
    assert_eq!(sig, retired.signature);
    assert_eq!(retired.verify_tenant(LOG, 0, &value, crypto), Ok(()));

    let mut newer = bytes;
    newer[1] = 2;
    v.error(
        "newer_version",
        KtEntry::decode(&newer),
        CoreError::UnsupportedVersion(2),
    );
}

/// S0b T6a: C2SP signed note, `0x04` Ed25519 witness quorum, latest directory root,
/// and RFC 6962 consistency verification (`spec/08-key-transparency.md`).
fn kt_checkpoint_cases(v: &mut Vectors) {
    use gotthard_core::kt::{
        base64, decode_note, key_id, verify_checkpoint, verify_latest_root, EpochRoot,
        QuorumPolicy, WitnessKey,
    };
    use openmls_traits::signatures::Signer;

    let p = SeededProvider::new("kt_checkpoint");
    let id = Identity::new();
    // Deterministic RFC 8032 test keys: test 1 (log), test 2 (own witness), test 3 (external).
    let log_signer = &id.signer;
    let own_signer = id.code.bind(&unhex(RECOVERY_PUBLIC), p.crypto()).unwrap();
    let ext_seed: [u8; 32] =
        unhex("833fe62409237b9d62ec77587520911e9a759cec1d19755b7da901b96dca3d42")
            .try_into()
            .unwrap();
    let ext_pub = unhex("ec172b93ad5e563bf4932c70e1245034c35467ef2efd4d64ebf819683467e2bf");
    let ext_signer = gotthard_core::RecoveryCode::parse(
        &kat_support::identity::reference_printable(&ext_seed, p.crypto()),
        p.crypto(),
    )
    .unwrap()
    .bind(&ext_pub, p.crypto())
    .unwrap();

    let origin = "gotthard.ch/kt-dir/v1";
    let own_name = "witness.gotthard.ch/v1";
    let ext_name = "ext1.example/v1";
    let time: u64 = 1_765_843_200;

    let leaf = EpochRoot {
        akd_epoch: 7,
        root: [0x11; 32],
        logged_at: time,
    };
    let tree_root = leaf.leaf_hash(p.crypto()).unwrap();
    let text = format!("{origin}\n1\n{}\n", base64::encode(&tree_root));

    let log_kid = key_id(origin, 0x01, log_signer.public(), p.crypto()).unwrap();
    let own_kid = key_id(own_name, 0x04, own_signer.public(), p.crypto()).unwrap();
    let ext_kid = key_id(ext_name, 0x04, ext_signer.public(), p.crypto()).unwrap();

    let make_log_line = |t: &str| {
        let sig = log_signer.sign(t.as_bytes()).unwrap();
        let mut raw = Vec::with_capacity(4 + sig.len());
        raw.extend_from_slice(&log_kid);
        raw.extend_from_slice(&sig);
        format!("— {origin} {}\n", base64::encode(&raw))
    };
    let make_cosig_line = |name: &str, kid: [u8; 4], signer: &dyn Signer, t: &str, ts: u64| {
        let msg = format!("cosignature/v1\ntime {ts}\n{t}");
        let sig = signer.sign(msg.as_bytes()).unwrap();
        let mut raw = Vec::with_capacity(4 + 8 + sig.len());
        raw.extend_from_slice(&kid);
        raw.extend_from_slice(&ts.to_be_bytes());
        raw.extend_from_slice(&sig);
        format!("— {name} {}\n", base64::encode(&raw))
    };

    let policy = QuorumPolicy::new(
        WitnessKey {
            name: own_name.to_owned(),
            ed25519: own_signer.public().to_vec(),
        },
        vec![WitnessKey {
            name: ext_name.to_owned(),
            ed25519: ext_signer.public().to_vec(),
        }],
        1,
        1,
    )
    .unwrap();

    v.text("inputs", "origin", origin);
    v.bytes("inputs", "log_public_key", log_signer.public());
    v.bytes("inputs", "log_key_id", &log_kid);
    v.text("inputs", "own_witness", own_name);
    v.bytes("inputs", "own_public_key", own_signer.public());
    v.bytes("inputs", "own_key_id", &own_kid);
    v.text("inputs", "ext_witness", ext_name);
    v.bytes("inputs", "ext_public_key", ext_signer.public());
    v.bytes("inputs", "ext_key_id", &ext_kid);

    let log_line = make_log_line(&text);
    let own_line = make_cosig_line(own_name, own_kid, &own_signer, &text, time);
    let ext_line = make_cosig_line(ext_name, ext_kid, &ext_signer, &text, time + 5);

    let valid_note = format!("{text}\n{log_line}{own_line}{ext_line}");
    v.text("valid_checkpoint", "expect", "ok");
    v.bytes("valid_checkpoint", "tree_root", &tree_root);
    let frozen_bytes = v.sealed("valid_checkpoint", valid_note.as_bytes());
    let decoded = decode_note(&frozen_bytes).unwrap();
    assert_eq!(decoded.encode().as_bytes(), frozen_bytes.as_slice());
    let verified =
        verify_checkpoint(&decoded, origin, log_signer.public(), &policy, p.crypto()).unwrap();
    assert_eq!(verified.cosig_time(own_name), Some(time));
    assert_eq!(verified.cosig_time(ext_name), Some(time + 5));
    assert_eq!(verified.external_time(), time + 5);
    let latest = verify_latest_root(&verified, &leaf, &[], p.crypto()).unwrap();
    assert_eq!(latest.epoch_root(), &leaf);

    // Negative 1: duplicate witness line -> Codec.
    let dup_note = format!("{text}\n{log_line}{own_line}{ext_line}{ext_line}");
    let dup_wire = v.sealed("duplicate_witness", dup_note.as_bytes());
    v.error(
        "duplicate_witness",
        decode_note(&dup_wire),
        CoreError::Codec,
    );

    // Negative 2: missing log signature -> KtQuorum.
    let no_log_note = format!("{text}\n{own_line}{ext_line}");
    let no_log_wire = v.sealed("missing_log_sig", no_log_note.as_bytes());
    let no_log_decoded = decode_note(&no_log_wire).unwrap();
    v.error(
        "missing_log_sig",
        verify_checkpoint(
            &no_log_decoded,
            origin,
            log_signer.public(),
            &policy,
            p.crypto(),
        ),
        CoreError::KtQuorum,
    );

    // Negative 3: external cosignature with time 0 does not count -> KtQuorum.
    let ext_zero = make_cosig_line(ext_name, ext_kid, &ext_signer, &text, 0);
    let zero_note = format!("{text}\n{log_line}{own_line}{ext_zero}");
    let zero_wire = v.sealed("time_zero_cosig", zero_note.as_bytes());
    let zero_decoded = decode_note(&zero_wire).unwrap();
    v.error(
        "time_zero_cosig",
        verify_checkpoint(
            &zero_decoded,
            origin,
            log_signer.public(),
            &policy,
            p.crypto(),
        ),
        CoreError::KtQuorum,
    );
}

fixtures! {
    item_seal => item_cases, history_wrap => history_cases,
    history_bridge => history_bridge_cases, removal_manifest => removal_manifest_cases, roster_sign => roster_cases, pending_veto => pending_veto_cases, labels => label_cases,
    chunked_item => chunked::cases, heartbeat => heartbeat_frame::cases,
    author_sig => author_cases, admin_approval => admin_approval_cases,
    tenant_policy => tenant_policy_cases,
    space_policy => space_policy_cases,
    kt_entry => kt_entry_cases,
    kt_epoch_root => kt_epoch_root_cases, kt_checkpoint => kt_checkpoint_cases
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
