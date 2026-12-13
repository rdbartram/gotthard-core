use gotthard_core::recovery_code::{generate_recovery_key, RecoveryCode};
use gotthard_core::{AccountId, CoreError};
use openmls_libcrux_crypto::Provider;
use openmls_traits::OpenMlsProvider;

const CROCKFORD_ALPHABET: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";

#[test]
fn printable_roundtrip() {
    let p = Provider::default();
    let crypto = p.crypto();
    let (code, public) = generate_recovery_key(&p).unwrap();
    let printable = code.to_printable(crypto).unwrap();
    let parsed = RecoveryCode::parse(&printable, crypto).unwrap();
    let kp = parsed.bind(&public, crypto).unwrap();
    assert_eq!(kp.public(), public.as_slice());
}

#[test]
fn printable_format_is_gr1_and_14_groups() {
    let p = Provider::default();
    let crypto = p.crypto();
    let (code, _public) = generate_recovery_key(&p).unwrap();
    let re = regex_lite::Regex::new(r"^GR1(-[0-9A-HJKMNP-TV-Z]{4}){14}$").unwrap();
    let printable = code.to_printable(crypto).unwrap();
    assert!(re.is_match(&printable));
}

#[test]
fn parse_accepts_lowercase_spaces_and_confusables() {
    let p = Provider::default();
    let crypto = p.crypto();
    let (code, public) = generate_recovery_key(&p).unwrap();
    let printable = code.to_printable(crypto).unwrap();
    // lower-case, '-' -> ' ', every '0' -> 'O', every '1' -> 'l'
    let mangled = printable
        .to_lowercase()
        .replace('-', " ")
        .replace('0', "O")
        .replace('1', "l");
    assert!(RecoveryCode::parse(&mangled, crypto)
        .unwrap()
        .bind(&public, crypto)
        .is_ok());
}

#[test]
fn single_char_typo_is_rejected_as_checksum_error() {
    let p = Provider::default();
    let crypto = p.crypto();
    let (code, public) = generate_recovery_key(&p).unwrap();
    let printable = code.to_printable(crypto).unwrap();

    // Strip "GR1-" and hyphens to obtain the 56 payload characters.
    let body: Vec<u8> = printable
        .strip_prefix("GR1-")
        .unwrap()
        .bytes()
        .filter(|&b| b != b'-')
        .collect();
    assert_eq!(body.len(), 56);

    // All 56 positions x 31 substitutions = 1736 variants.
    let mut variants = Vec::with_capacity(56 * 31);
    for pos in 0..56 {
        let orig = body[pos];
        for &sub in CROCKFORD_ALPHABET {
            if sub == orig {
                continue;
            }
            let mut mutated = body.clone();
            mutated[pos] = sub;
            let mut formatted = String::from("GR1");
            for chunk in mutated.chunks(4) {
                formatted.push('-');
                formatted.push_str(std::str::from_utf8(chunk).unwrap());
            }
            variants.push(formatted);
        }
    }
    assert_eq!(variants.len(), 1736);

    let rejected = variants
        .iter()
        .filter(|v| {
            matches!(
                RecoveryCode::parse(v, crypto),
                Err(CoreError::RecoveryCodeChecksum)
            )
        })
        .count();
    assert!(rejected >= 1730);
    assert!(variants.iter().all(|v| RecoveryCode::parse(v, crypto)
        .map(|c| c.bind(&public, crypto).is_err())
        .unwrap_or(true)));
}

#[test]
fn wrong_prefix_or_length_is_format_error() {
    let p = Provider::default();
    let crypto = p.crypto();
    let (code, _public) = generate_recovery_key(&p).unwrap();
    let printable = code.to_printable(crypto).unwrap();

    // Wrong prefix ("GR2-")
    let wrong_prefix = printable.replacen("GR1-", "GR2-", 1);
    assert!(matches!(
        RecoveryCode::parse(&wrong_prefix, crypto),
        Err(CoreError::RecoveryCodeFormat)
    ));

    // Too short (55 payload characters)
    let too_short = &printable[..printable.len() - 1];
    assert!(matches!(
        RecoveryCode::parse(too_short, crypto),
        Err(CoreError::RecoveryCodeFormat)
    ));

    // Too long (57 payload characters)
    let too_long = format!("{}A", printable.as_str());
    assert!(matches!(
        RecoveryCode::parse(&too_long, crypto),
        Err(CoreError::RecoveryCodeFormat)
    ));

    // Disallowed character ('U' is excluded from Crockford base32)
    let mut with_u = printable.as_str().to_string();
    with_u.replace_range(4..5, "U");
    assert!(matches!(
        RecoveryCode::parse(&with_u, crypto),
        Err(CoreError::RecoveryCodeFormat)
    ));

    // Missing "GR1" prefix (56 valid payload characters alone)
    let missing_prefix = printable.strip_prefix("GR1-").unwrap();
    assert!(matches!(
        RecoveryCode::parse(missing_prefix, crypto),
        Err(CoreError::RecoveryCodeFormat)
    ));
}

#[test]
fn code_for_other_key_gives_key_mismatch() {
    let p = Provider::default();
    let crypto = p.crypto();
    let (code_a, _public_a) = generate_recovery_key(&p).unwrap();
    let (_code_b, public_b) = generate_recovery_key(&p).unwrap();
    assert!(matches!(
        code_a.bind(&public_b, crypto),
        Err(CoreError::RecoveryKeyMismatch)
    ));
}

#[test]
fn seal_keypair_is_deterministic_and_account_bound() {
    let p = Provider::default();
    let crypto = p.crypto();
    let (code, _public) = generate_recovery_key(&p).unwrap();
    let acct_a = AccountId::random(p.rand()).unwrap();
    let acct_b = AccountId::random(p.rand()).unwrap();

    let kp_a1 = code.seal_keypair(acct_a, crypto).unwrap();
    let kp_a2 = code.seal_keypair(acct_a, crypto).unwrap();
    let kp_b = code.seal_keypair(acct_b, crypto).unwrap();

    assert_eq!(kp_a1.public, kp_a2.public);
    assert_eq!(&*kp_a1.private, &*kp_a2.private);
    assert_ne!(kp_a1.public, kp_b.public);
    assert_ne!(&*kp_a1.private, &*kp_b.private);
}

#[test]
fn pre_gp1_recovery_seed_is_unchanged() {
    let seed = include_str!("../../../fuzz/seeds/recovery_code_parse/valid_code.txt");
    let p = Provider::new().unwrap();
    let code = RecoveryCode::parse(seed, p.crypto()).unwrap();
    assert!(code.to_printable(p.crypto()).unwrap().as_str() == seed);
}
