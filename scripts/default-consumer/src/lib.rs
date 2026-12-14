use gotthard_core::{
    account::Account,
    history::{unwrap_chain, ArchiveEntry, WrappedHistoryKey},
    space::Space,
    AccountId, CoreError,
};
use openmls_traits::crypto::OpenMlsCrypto;

pub fn restore_archived_space_key(
    account: &mut Account,
    space: &mut Space,
    wraps: &[WrappedHistoryKey],
    entry: &ArchiveEntry,
    (account_id, account_epoch): (AccountId, u64),
    space_epoch: u64,
    crypto: &impl OpenMlsCrypto,
) -> Result<(), CoreError> {
    let newest = account.current_history_key().ok_or(CoreError::HistoryGap {
        epoch: account.epoch(),
    })?;
    let recovered = unwrap_chain(newest, wraps, account_epoch, crypto)?;
    account.history_mut().extend(recovered);

    let (key, _) = account.open_archive(
        entry,
        account_id,
        account_epoch,
        space.id(),
        space_epoch,
        crypto,
    )?;
    space.history_mut().insert(key);
    Ok(())
}
