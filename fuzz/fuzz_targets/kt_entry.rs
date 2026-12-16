#![no_main]

use gotthard_core::{
    kt::{check_kt_history, check_kt_tenant_successor, KtEntry, KT_DIRECTORY_ORIGIN as LOG},
    AccountId,
};
use libfuzzer_sys::fuzz_target;
use openmls_libcrux_crypto::Provider;
use openmls_traits::OpenMlsProvider;

fuzz_target!(|data: &[u8]| {
    let Ok(entry) = KtEntry::decode(data) else {
        return;
    };
    assert_eq!(entry.encode().unwrap(), data);
    let provider = Provider::default();
    match entry {
        KtEntry::Account(value) => {
            let history = [value.clone(), value];
            let account = AccountId([0; 32]);
            assert!(check_kt_history(LOG, account, &history, &[], provider.crypto()).is_err());
        }
        KtEntry::Tenant(value) => {
            // Never its own successor: the version must rise.
            assert!(
                check_kt_tenant_successor(LOG, Some(&value), &value, provider.crypto()).is_err()
            );
            let _ = check_kt_tenant_successor(LOG, None, &value, provider.crypto());
        }
        KtEntry::Retired(_) => {}
    }
});
