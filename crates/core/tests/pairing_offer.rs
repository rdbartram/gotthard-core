use gotthard_core::{account::PairingOffer, CoreError};
use gotthard_testkit::sample;
use gotthard_testkit::{HonestServer, TestClient};

const GP1: &str = include_str!("../../../fuzz/seeds/pairing_offer_parse/valid_offer.txt");

#[test]
fn printable_offer_round_trip() {
    let (a, _) = TestClient::first_device(&mut HonestServer::default(), sample(0));
    let offer = a.account.start_pairing(&a.p).unwrap();
    let printable = offer.to_printable().unwrap();
    let parsed = PairingOffer::from_printable(&printable).unwrap();
    assert!(offer.to_bytes() == parsed.to_bytes());
}

#[test]
fn one_character_error_fails_checksum() {
    let mut typo = GP1.to_owned();
    typo.replace_range(24..25, if &GP1[24..25] == "0" { "1" } else { "0" });
    assert!(matches!(
        PairingOffer::from_printable(&typo),
        Err(CoreError::PairingCodeMismatch)
    ));
}

#[test]
fn wrong_length_or_nonzero_padding_is_rejected() {
    for s in [
        "",
        &GP1[..GP1.len() - 1],
        &format!("{GP1}0"),
        // The fixed offer ends in 8. Changing it to 9 flips only a padding bit.
        &format!("{}9", &GP1[..GP1.len() - 1]),
    ] {
        assert!(matches!(
            PairingOffer::from_printable(s),
            Err(CoreError::Codec)
        ));
    }
}

#[test]
fn human_input_accepts_case_separators_and_aliases() {
    let input = GP1
        .to_lowercase()
        .replace('-', " \t\n")
        .replace('0', "o")
        .replacen('1', "i", 1)
        .replace('1', "l");
    let parsed = PairingOffer::from_printable(&input).unwrap();
    assert!(parsed.to_printable().unwrap().as_str() == GP1);
    assert!(PairingOffer::from_printable(&GP1.replace('-', "")).is_ok());
}

#[test]
fn known_answer() {
    // Fixed bytes 00..5f. The seed uses an independent RFC 4648 encoder
    // with the alphabet translated to Crockford after removing padding.
    let raw: Vec<_> = (0..96).collect();
    let offer = PairingOffer::from_bytes(&raw).unwrap();
    assert!(offer.to_printable().unwrap().as_str() == GP1);
    assert!(
        PairingOffer::from_printable(GP1)
            .unwrap()
            .to_bytes()
            .as_slice()
            == raw
    );
}

#[test]
fn wrong_version_with_valid_checksum() {
    let wrong = "GP1-0800-20G3-0G2G-C1R8-1450-P30D-1R7H-048J-2CA1-A5GQ-30CH-M6RW-3MF1-Y811-48HJ-8996-4WM2-JAHB-5GPJ-WBSG-64S3-6D1N-6RVK-GE9T-7CY3-TFHZ-810M-4GT4-8N34-EJ29-995M-RKAE-9X85-2MJK-AHAN-CNTR-B5D5-PQ2X-BSFQ-Z5G";
    assert!(matches!(
        PairingOffer::from_printable(wrong),
        Err(CoreError::UnsupportedVersion(2))
    ));
}

#[test]
fn rejects_other_prefixes_and_non_crockford_symbols() {
    for input in [
        GP1.replacen("GP1", "GR1", 1),
        GP1.replacen('0', "U", 1),
        GP1.replacen('0', "０", 1),
    ] {
        assert!(matches!(
            PairingOffer::from_printable(&input),
            Err(CoreError::Codec)
        ));
    }
}
