use super::{wire, Vectors};
use gotthard_core::{decode_exact, SecurityEvent, VecSink, FRESHNESS_WARN_SECS};
use gotthard_testkit::{sample, HonestServer, TestClient};
use openmls::prelude::{GroupId, MlsGroup, MlsMessageIn, ProcessedMessageContent};
use openmls_traits::OpenMlsProvider;

// Freeze the inner frame. The authenticated MLS transport uses fresh session keys.
pub fn cases(v: &mut Vectors) {
    let t = 1_700_000_000u64;
    let mut server = HonestServer::default();
    let mut a = TestClient::first_device(&mut server, sample(t)).0;
    let mut b = a.add_own_device(&mut server, sample(t + 1));
    let group = GroupId::from_slice(&a.account.id().0);
    let epoch = a.account.epoch();
    let sent_at = t + 30;
    let sent = a.account.heartbeat(&a.p, sample(sent_at)).unwrap();
    let message: MlsMessageIn = decode_exact(&sent).unwrap();
    let mut raw_peer = MlsGroup::load(b.p.storage(), &group).unwrap().unwrap();
    let opened = raw_peer
        .process_message(&b.p, message.try_into_protocol_message().unwrap())
        .unwrap();
    let ProcessedMessageContent::ApplicationMessage(app) = opened.into_content() else {
        panic!("expected heartbeat application message");
    };
    let frame = v.sealed("current_epoch", &app.into_bytes());
    v.bytes("current_epoch", "epoch", &epoch.to_be_bytes());
    v.bytes("current_epoch", "sent_at", &sent_at.to_be_bytes());
    v.text("current_epoch", "expect", "ok");
    // Re-authenticate both frozen payloads and pass them to the production receiver.
    let mut sender = MlsGroup::load(a.p.storage(), &group).unwrap().unwrap();
    let mut send_frame = |frame: &[u8], at| {
        let msg = sender
            .create_message(&a.p, a.device.signer(), frame)
            .unwrap();
        b.account.process(&b.p, &wire(&msg), sample(at)).unwrap();
    };
    send_frame(&frame, sent_at);
    // A fresh inner timestamp would refresh the receiver if it admitted any of these frames.
    let mut fresh = frame;
    fresh[12..].copy_from_slice(&(sent_at + 1).to_be_bytes());
    let mut stale = fresh.clone();
    stale[11] ^= 1;
    let mut bad_tag = fresh.clone();
    bad_tag[0] ^= 1;
    let mut long = fresh.clone();
    long.push(0);
    for (case, bytes) in [
        ("wrong_epoch", stale.as_slice()),
        ("bad_tag", bad_tag.as_slice()),
        ("short", &fresh[..fresh.len() - 1]),
        ("long", long.as_slice()),
    ] {
        let frozen = v.sealed(case, bytes);
        v.text(case, "expect", "ignored");
        send_frame(&frozen, sent_at + 1);
    }
    let mut sink = VecSink::default();
    b.account
        .check_freshness(sample(sent_at + FRESHNESS_WARN_SECS - 1), &mut sink);
    assert!(sink.0.is_empty());
    b.account
        .check_freshness(sample(sent_at + FRESHNESS_WARN_SECS), &mut sink);
    assert_eq!(
        sink.0,
        [SecurityEvent::FreshnessWarning {
            group: b.account.id(),
            last_commit_at: sent_at
        }]
    );
}
