//! Revision-isolation tests for per-item keys (`item_version` N vs N+1), ready for spec/05
//! share links.

use gotthard_core::{
    account::Account,
    authorship::{
        ciphertext_hash, sign_object, AuthorRef, SignedKind, SpaceAuthorDirectory,
        SpaceMembershipInterval,
    },
    device::Device,
    generate_recovery_key,
    history::{HistoryChain, HistoryKey},
    item::{open_item, seal_item, ContentType, ItemHeader, SealedItem},
    labels,
    roster::RosterView,
    AccountId, CoreError, ItemId, SpaceId, VecSink, GOTTHARD_SUITE,
};
use gotthard_testkit::sample;
use openmls_libcrux_crypto::Provider;
use openmls_traits::{crypto::OpenMlsCrypto, OpenMlsProvider};
use proptest::prelude::*;
use std::sync::OnceLock;
use tls_codec::{Serialize as _, TlsSerialize, TlsSize, VLByteSlice};

#[derive(TlsSerialize, TlsSize)]
struct ShareItemKeyInfo<'a> {
    label: VLByteSlice<'a>,
    header: ItemHeader,
}

struct SharedAuthor {
    device: Device,
    roster: RosterView,
}

fn shared_author() -> &'static SharedAuthor {
    static AUTHOR: OnceLock<SharedAuthor> = OnceLock::new();
    AUTHOR.get_or_init(|| {
        let p = Provider::new().unwrap();
        let account_id = AccountId::random(p.rand()).unwrap();
        let device = Device::generate(&p, account_id).unwrap();
        let (code, rec_pk) = generate_recovery_key(&p).unwrap();
        let rec_seal_pk = code.seal_keypair(account_id, p.crypto()).unwrap().public;
        let (mut account, _) =
            Account::create(&p, &device, rec_pk, rec_seal_pk, None, sample(1_000)).unwrap();
        let roster = account.roster().clone();
        SharedAuthor { device, roster }
    })
}

fn resign(sealed: &mut SealedItem, author: &SharedAuthor, crypto: &impl OpenMlsCrypto) {
    let aad = sealed.header.tls_serialize_detached().unwrap();
    let ct_hash = ciphertext_hash(&sealed.nonce, &sealed.ct, crypto).unwrap();
    sealed.author = sign_object(
        SignedKind::Item,
        &aad,
        ct_hash,
        author.device.signer(),
        AuthorRef {
            account: author.device.account,
            device: author.device.id,
            roster_version: 0,
        },
        crypto,
    )
    .unwrap()
    .0;
}

/// Derive the spec/01 per-revision item key `K_item` that a spec/05 share link wraps for one
/// pinned `(space, epoch, item, item_version)` header.
fn derive_share_item_key(
    history_key: &HistoryKey,
    header: ItemHeader,
    crypto: &impl OpenMlsCrypto,
) -> Vec<u8> {
    let info = ShareItemKeyInfo {
        label: VLByteSlice(labels::ITEM.as_bytes()),
        header,
    }
    .tls_serialize_detached()
    .unwrap();
    crypto
        .hkdf_expand(
            GOTTHARD_SUITE.hash_algorithm(),
            history_key.as_bytes(),
            &info,
            GOTTHARD_SUITE.aead_key_length(),
        )
        .unwrap()
        .as_slice()
        .to_vec()
}

fn assert_revision_n_key_cannot_open_revision_n_plus_1(
    p: &Provider,
    space: SpaceId,
    epoch: u64,
    item_id: ItemId,
    rev_n: u32,
    pt_n: &[u8],
    pt_next: &[u8],
) {
    let author = shared_author();
    let author_ref = AuthorRef {
        account: author.device.account,
        device: author.device.id,
        roster_version: 0,
    };
    let mut roster = author.roster.clone();
    let membership = [SpaceMembershipInterval {
        space,
        account: author.device.account,
        first_epoch: epoch,
        last_epoch: epoch,
    }];
    let mut dir = SpaceAuthorDirectory {
        rosters: &mut roster,
        membership: &membership,
    };
    let mut sink = VecSink::default();

    let rev_next = rev_n.checked_add(1).expect("rev_n must be < u32::MAX");
    let h = HistoryKey::from_bytes(space, epoch, [0x5A; 32]);
    let mut chain = HistoryChain::new();
    chain.insert(h.clone());

    let sealed_n = seal_item(
        &h,
        item_id,
        rev_n,
        ContentType::File,
        pt_n,
        author.device.signer(),
        author_ref,
        p,
    )
    .unwrap();
    let sealed_next = seal_item(
        &h,
        item_id,
        rev_next,
        ContentType::File,
        pt_next,
        author.device.signer(),
        author_ref,
        p,
    )
    .unwrap();
    assert_eq!(sealed_n.header.item_version, rev_n);
    assert_eq!(sealed_next.header.item_version, rev_next);

    // Members holding H(epoch) can open both revisions cleanly.
    assert_eq!(
        open_item(
            &sealed_n,
            space,
            item_id,
            &chain,
            &mut dir.unmigrated_fixture(),
            sample(1_100),
            p.crypto(),
            &mut sink,
        )
        .unwrap()
        .as_slice(),
        pt_n
    );
    assert_eq!(
        open_item(
            &sealed_next,
            space,
            item_id,
            &chain,
            &mut dir.unmigrated_fixture(),
            sample(1_100),
            p.crypto(),
            &mut sink,
        )
        .unwrap()
        .as_slice(),
        pt_next
    );

    // Derive the share-link item keys for revision N and revision N+1.
    let k_n = derive_share_item_key(&h, sealed_n.header, p.crypto());
    let k_next = derive_share_item_key(&h, sealed_next.header, p.crypto());
    assert_ne!(k_n, k_next);

    let aad_n = sealed_n.header.tls_serialize_detached().unwrap();
    let aad_next = sealed_next.header.tls_serialize_detached().unwrap();

    // Sanity: K_item(N) opens revision N, and K_item(N+1) opens revision N+1.
    let raw_n = p
        .crypto()
        .aead_decrypt(
            GOTTHARD_SUITE.aead_algorithm(),
            &k_n,
            &sealed_n.ct,
            &sealed_n.nonce,
            &aad_n,
        )
        .unwrap();
    assert!(raw_n.starts_with(pt_n));
    let raw_next = p
        .crypto()
        .aead_decrypt(
            GOTTHARD_SUITE.aead_algorithm(),
            &k_next,
            &sealed_next.ct,
            &sealed_next.nonce,
            &aad_next,
        )
        .unwrap();
    assert!(raw_next.starts_with(pt_next));

    // A share-link key for revision N must NOT open revision N+1 under either AAD.
    assert!(p
        .crypto()
        .aead_decrypt(
            GOTTHARD_SUITE.aead_algorithm(),
            &k_n,
            &sealed_next.ct,
            &sealed_next.nonce,
            &aad_next,
        )
        .is_err());
    assert!(p
        .crypto()
        .aead_decrypt(
            GOTTHARD_SUITE.aead_algorithm(),
            &k_n,
            &sealed_next.ct,
            &sealed_next.nonce,
            &aad_n,
        )
        .is_err());

    // Symmetrically, K_item(N+1) must NOT open revision N under either AAD.
    assert!(p
        .crypto()
        .aead_decrypt(
            GOTTHARD_SUITE.aead_algorithm(),
            &k_next,
            &sealed_n.ct,
            &sealed_n.nonce,
            &aad_n,
        )
        .is_err());
    assert!(p
        .crypto()
        .aead_decrypt(
            GOTTHARD_SUITE.aead_algorithm(),
            &k_next,
            &sealed_n.ct,
            &sealed_n.nonce,
            &aad_next,
        )
        .is_err());

    // Downgrading or upgrading the header version on the wire fails authorship before AEAD,
    // and even if re-signed by the author still fails HKDF + AEAD with ItemOpenFailed.
    let mut downgraded = sealed_next;
    downgraded.header.item_version = rev_n;
    assert_eq!(
        open_item(
            &downgraded,
            space,
            item_id,
            &chain,
            &mut dir.unmigrated_fixture(),
            sample(1_100),
            p.crypto(),
            &mut sink,
        )
        .unwrap_err(),
        CoreError::AuthorSignatureInvalid
    );
    resign(&mut downgraded, author, p.crypto());
    assert_eq!(
        open_item(
            &downgraded,
            space,
            item_id,
            &chain,
            &mut dir.unmigrated_fixture(),
            sample(1_100),
            p.crypto(),
            &mut sink,
        )
        .unwrap_err(),
        CoreError::ItemOpenFailed
    );

    let mut upgraded = sealed_n;
    upgraded.header.item_version = rev_next;
    assert_eq!(
        open_item(
            &upgraded,
            space,
            item_id,
            &chain,
            &mut dir.unmigrated_fixture(),
            sample(1_100),
            p.crypto(),
            &mut sink,
        )
        .unwrap_err(),
        CoreError::AuthorSignatureInvalid
    );
    resign(&mut upgraded, author, p.crypto());
    assert_eq!(
        open_item(
            &upgraded,
            space,
            item_id,
            &chain,
            &mut dir.unmigrated_fixture(),
            sample(1_100),
            p.crypto(),
            &mut sink,
        )
        .unwrap_err(),
        CoreError::ItemOpenFailed
    );
}

#[test]
fn item_revision_n_key_cannot_open_revision_n_plus_1() {
    let p = Provider::new().unwrap();
    let space = SpaceId::random(p.rand()).unwrap();
    let item_id = ItemId::random(p.rand()).unwrap();

    // v1 -> v2 (initial share-link reseal case from task-11-rereview n2).
    assert_revision_n_key_cannot_open_revision_n_plus_1(
        &p,
        space,
        1,
        item_id,
        1,
        b"shared revision 1",
        b"updated revision 2",
    );

    // Arbitrary higher revision N -> N+1, including identical plaintext body.
    assert_revision_n_key_cannot_open_revision_n_plus_1(
        &p,
        space,
        7,
        item_id,
        42,
        b"same plaintext across revisions",
        b"same plaintext across revisions",
    );
}

proptest! {
    #[test]
    fn share_key_for_any_revision_n_cannot_open_n_plus_1(
        space_bytes in any::<[u8; 32]>(),
        item_bytes in any::<[u8; 16]>(),
        epoch in any::<u64>(),
        rev_n in 1u32..u32::MAX,
        pt_n in proptest::collection::vec(any::<u8>(), 0..=256),
        pt_next in proptest::collection::vec(any::<u8>(), 0..=256),
    ) {
        let p = Provider::new().unwrap();
        assert_revision_n_key_cannot_open_revision_n_plus_1(
            &p,
            SpaceId(space_bytes),
            epoch,
            ItemId(item_bytes),
            rev_n,
            &pt_n,
            &pt_next,
        );
    }
}
