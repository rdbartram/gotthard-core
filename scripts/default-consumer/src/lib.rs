use gotthard_core::{
    account::{Account, AccountEvent, AccountReceiveStorage},
    history::{unwrap_chain, ArchiveEntry, WrappedHistoryKey},
    space::Space,
    AccountId, CoreError, TimeSample,
};
use openmls_traits::{crypto::OpenMlsCrypto, OpenMlsProvider};

#[allow(clippy::too_many_arguments)]
pub fn restore_archived_space_key(
    account: &mut Account,
    space: &mut Space,
    wraps: &[WrappedHistoryKey],
    entry: &ArchiveEntry,
    (account_id, account_epoch): (AccountId, u64),
    space_epoch: u64,
    now: TimeSample,
    crypto: &impl OpenMlsCrypto,
    verification: &mut gotthard_core::history::WrapVerification<
        '_,
        impl gotthard_core::authorship::AuthorDirectory,
    >,
) -> Result<(), CoreError> {
    let newest = account.current_history_key().ok_or(CoreError::HistoryGap {
        epoch: account.epoch(),
    })?;
    let recovered = unwrap_chain(newest, wraps, account_epoch, crypto, verification)?;
    account.history_mut().extend(recovered);

    let (key, _) = account.open_archive(
        entry,
        account_id,
        account_epoch,
        space.id(),
        space_epoch,
        now,
        crypto,
        verification.sink,
    )?;
    space.history_mut().insert(key);
    Ok(())
}

// Compile both public receive entry points without assuming a concrete storage backend.
pub fn receive_account_message<P: OpenMlsProvider>(
    account: &mut Account,
    provider: &P,
    ciphertext: &[u8],
    now: TimeSample,
    sink: Option<&mut dyn gotthard_core::SecurityEventSink>,
) -> Result<Vec<AccountEvent>, CoreError>
where
    P::StorageProvider: AccountReceiveStorage<P>,
{
    match sink {
        Some(sink) => account.process_with_events(provider, ciphertext, now, sink),
        None => account.process(provider, ciphertext, now),
    }
}
