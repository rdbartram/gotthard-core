use super::{provider::SeededProvider, unhex};
use gotthard_core::device::SignatureKeyPair;
use gotthard_core::{
    labels, roster::*, AccountId, DeviceId, RecoveryCode, GOTTHARD_SUITE, PROTOCOL_VERSION,
};
use openmls_traits::{crypto::OpenMlsCrypto, OpenMlsProvider};
use zeroize::Zeroizing;

pub const DEVICE_PUBLIC: &str = "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a";
pub const RECOVERY_PUBLIC: &str =
    "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c";

pub struct Identity {
    pub signing_seed: Zeroizing<[u8; 32]>,
    pub recovery_seed: Zeroizing<[u8; 32]>,
    pub signer: SignatureKeyPair,
    pub code: RecoveryCode,
}

impl Identity {
    pub fn new() -> Self {
        let p = SeededProvider::new("identities");
        let signing_seed = Zeroizing::new(p.draw());
        let recovery_seed = Zeroizing::new(p.draw());
        let device_code = reference_printable(&signing_seed, p.crypto());
        let signer = RecoveryCode::parse(&device_code, p.crypto())
            .unwrap()
            .bind(&unhex(DEVICE_PUBLIC), p.crypto())
            .unwrap();
        let printable = reference_printable(&recovery_seed, p.crypto());
        let code = RecoveryCode::parse(&printable, p.crypto()).unwrap();
        assert!(*code.to_printable(p.crypto()).unwrap() == *printable);
        code.bind(&unhex(RECOVERY_PUBLIC), p.crypto()).unwrap();
        Self {
            signing_seed,
            recovery_seed,
            signer,
            code,
        }
    }

    pub fn roster(&self, p: &SeededProvider, account: AccountId, device: DeviceId) -> SignedRoster {
        DeviceRoster {
            version_tag: PROTOCOL_VERSION,
            account,
            version: 0,
            prev: [0; 32],
            devices: vec![RosterEntry {
                device,
                signature_key: self.signer.to_public_vec(),
                added_at: 1700000000,
            }],
            recovery_signers: vec![RecoverySigner {
                kind: RecoverySignerKind::UserRecovery,
                signature_key: unhex(RECOVERY_PUBLIC),
                threshold: 1,
                tenant_policy: None,
            }],
            recovery_seal_key: self.code.seal_keypair(account, p.crypto()).unwrap().public,
            tenant_seal_key: None,
            recovery_mode: Default::default(),
            removals: Vec::new(),
        }
        .sign(&self.signer, SignerKind::Device)
        .unwrap()
    }
}

// Construct the printable input from the public RFC seed independently of the core formatter.
pub fn reference_printable(key: &[u8; 32], crypto: &impl OpenMlsCrypto) -> Zeroizing<String> {
    let raw = Zeroizing::new([&[1u8][..], key].concat());
    let input = Zeroizing::new([labels::RECOVERY_CODE.as_bytes(), &raw].concat());
    let hash = crypto
        .hash(GOTTHARD_SUITE.hash_algorithm(), &input)
        .unwrap();
    let raw = Zeroizing::new([raw.as_slice(), &hash[..2]].concat());
    let mut out = Zeroizing::new(String::from("GR1"));
    let (blocks, remainder) = raw.as_chunks::<5>();
    assert!(remainder.is_empty());
    for block in blocks {
        let bits = block.iter().fold(0u64, |acc, b| (acc << 8) | u64::from(*b));
        for j in (0..8).rev() {
            if j == 7 || j == 3 {
                out.push('-');
            }
            out.push(
                b"0123456789ABCDEFGHJKMNPQRSTVWXYZ"[((bits >> (5 * j)) & 31) as usize] as char,
            );
        }
    }
    out
}
