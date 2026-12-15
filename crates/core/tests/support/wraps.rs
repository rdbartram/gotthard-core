//! Trusted single-author fixture for the wrap primitive and paging tests.
use gotthard_core::{
    authorship::{
        AuthorDirectory, AuthorRef, AuthorStatus, SpaceAuthorDirectory, SpaceMembershipInterval,
    },
    device::Device,
    history::WrapVerification,
    AccountId, DeviceId, SecurityEventSink, SpaceId, TimeSample, VecSink,
};
use openmls_traits::crypto::OpenMlsCrypto;

pub(crate) fn genesis_author(device: &Device) -> AuthorRef {
    AuthorRef {
        account: device.account,
        device: device.id,
        roster_version: 0,
    }
}

pub(crate) struct FixtureRoster {
    author: AuthorRef,
    key: Vec<u8>,
}

impl AuthorDirectory for FixtureRoster {
    fn status(
        &mut self,
        account: AccountId,
        device: DeviceId,
        roster_version: u64,
        _: TimeSample,
        _: &impl OpenMlsCrypto,
        _: &mut dyn SecurityEventSink,
    ) -> AuthorStatus {
        if self.author
            == (AuthorRef {
                account,
                device,
                roster_version,
            })
        {
            AuthorStatus::Listed(self.key.clone())
        } else {
            AuthorStatus::Unknown
        }
    }
}

pub(crate) struct WrapFixture {
    roster: FixtureRoster,
    membership: [SpaceMembershipInterval; 1],
    sink: VecSink,
}

impl WrapFixture {
    pub(crate) fn new(device: &Device, space: SpaceId) -> Self {
        Self {
            roster: FixtureRoster {
                author: genesis_author(device),
                key: device.public_key().to_vec(),
            },
            membership: [SpaceMembershipInterval {
                space,
                account: device.account,
                first_epoch: 0,
                last_epoch: u64::MAX,
            }],
            sink: VecSink::default(),
        }
    }

    pub(crate) fn verification(&mut self) -> WrapVerification<'_, FixtureRoster> {
        WrapVerification {
            authors: SpaceAuthorDirectory {
                rosters: &mut self.roster,
                membership: &self.membership,
            }
            .into_unmigrated_fixture(),
            now: TimeSample {
                wall_secs: 100_000,
                mono_secs: 100_000,
                boot_id: [0; 16],
            },
            sink: &mut self.sink,
        }
    }
}
