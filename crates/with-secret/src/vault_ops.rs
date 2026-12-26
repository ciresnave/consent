// SPDX-License-Identifier: MIT OR Apache-2.0
//! `vault set` and `vault remove`: the two changes to the vault that need an
//! approval. They live here, not in the binary, so a test can refuse the
//! approval and look at the vault afterwards.

use jiff::civil::Date;
use jiff::Timestamp;

use crate::consent::{require_approval, Consent};
use crate::mask::masks_json;
use crate::suspect;
use crate::vault::{lanes_for_set, validate_value, Access, Protector, Secret, VaultStore};

/// What `vault set` stores, apart from the name.
pub struct NewSecret {
    pub value: String,
    pub env_var: String,
    pub access: Access,
    pub rotate_by: Option<Date>,
    /// `--lanes`, if given; otherwise the entry keeps the lanes it has.
    pub lanes: Option<String>,
}

/// Stores `secret` under `name` once `consent` approves, and returns the
/// warnings about its value. Nothing is written on any other answer.
pub fn set<P: Protector>(
    store: &VaultStore<P>,
    consent: &impl Consent,
    name: &str,
    secret: NewSecret,
    env: &[(String, String)],
) -> Result<Vec<String>, String> {
    validate_value(&secret.value)?;
    require_approval(consent, "store", name)?;
    let mut vault = store.load()?;
    let lanes = lanes_for_set(secret.lanes.as_deref(), vault.secrets.get(name))?;
    vault.secrets.insert(
        name.to_string(),
        Secret {
            value: secret.value,
            env_var: secret.env_var,
            access: secret.access,
            created_at: Timestamp::now(),
            rotate_by: secret.rotate_by,
            lanes,
        },
    );
    let warnings = suspect::audit_entry(&vault, name, env);
    store.save(&vault, masks_json(&vault)?)?;
    Ok(warnings)
}

/// Removes `name` once `consent` approves. Nothing is written on any other
/// answer.
pub fn remove<P: Protector>(
    store: &VaultStore<P>,
    consent: &impl Consent,
    name: &str,
) -> Result<(), String> {
    require_approval(consent, "remove", name)?;
    let mut vault = store.load()?;
    vault
        .secrets
        .remove(name)
        .ok_or_else(|| format!("no secret named {name}"))?;
    store.save(&vault, masks_json(&vault)?)
}

/// The value `vault set` stores: typed twice through `read`, which shows the
/// prompt it is given and returns one entry.
pub fn read_twice(mut read: impl FnMut(&str) -> Result<String, String>) -> Result<String, String> {
    let first = read("Value (not echoed): ")?;
    let second = read("Again: ")?;
    if first != second {
        return Err("the two entries differ".into());
    }
    Ok(first)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::consent::ConsentOutcome;
    use crate::vault::{MASKS_FILE, VAULT_FILE};
    use std::time::Duration;

    struct Plain;
    impl Protector for Plain {
        fn protect(&self, p: &[u8]) -> Result<Vec<u8>, String> {
            Ok(p.to_vec())
        }
        fn unprotect(&self, b: &[u8]) -> Result<Vec<u8>, String> {
            Ok(b.to_vec())
        }
    }

    struct Answers(fn() -> ConsentOutcome);
    impl Consent for Answers {
        fn ask(&self, _: &str, _: Duration) -> ConsentOutcome {
            (self.0)()
        }
    }

    fn refusals() -> [Answers; 3] {
        [
            Answers(|| ConsentOutcome::Denied),
            Answers(|| ConsentOutcome::TimedOut),
            Answers(|| ConsentOutcome::Unavailable("none".into())),
        ]
    }

    fn secret(value: &str) -> NewSecret {
        NewSecret {
            value: value.into(),
            env_var: "A_B".into(),
            access: Access::Read,
            rotate_by: None,
            lanes: Some("none".into()),
        }
    }

    /// A vault holding `OLD`, and the bytes of both its files.
    fn vault() -> (tempfile::TempDir, VaultStore<Plain>, [Vec<u8>; 2]) {
        let d = tempfile::tempdir().unwrap();
        let store = VaultStore {
            dir: d.path().to_path_buf(),
            protector: Plain,
        };
        let yes = Answers(|| ConsentOutcome::Approved);
        set(&store, &yes, "OLD", secret("old-value-123456"), &[]).unwrap();
        let bytes = files(&store);
        (d, store, bytes)
    }

    fn files(store: &VaultStore<Plain>) -> [Vec<u8>; 2] {
        [VAULT_FILE, MASKS_FILE].map(|f| std::fs::read(store.dir.join(f)).unwrap())
    }

    #[test]
    fn a_refused_set_leaves_the_vault_unchanged() {
        for no in refusals() {
            let (_d, store, before) = vault();
            for name in ["OLD", "NEW"] {
                let got = set(&store, &no, name, secret("new-value-123456"), &[]);
                assert!(got.is_err(), "{name}");
                assert!(files(&store) == before, "{name}");
            }
        }
    }

    #[test]
    fn a_refused_remove_leaves_the_vault_unchanged() {
        for no in refusals() {
            let (_d, store, before) = vault();
            assert!(remove(&store, &no, "OLD").is_err());
            assert!(files(&store) == before);
        }
    }

    #[test]
    fn an_approved_set_and_remove_change_the_vault() {
        let (_d, store, _) = vault();
        let yes = Answers(|| ConsentOutcome::Approved);
        set(&store, &yes, "NEW", secret("new-value-123456"), &[]).unwrap();
        assert!(store.load().unwrap().secrets.contains_key("NEW"));
        remove(&store, &yes, "OLD").unwrap();
        assert!(!store.load().unwrap().secrets.contains_key("OLD"));
    }

    #[test]
    fn two_different_entries_are_refused() {
        let mut typed = ["one", "two"].into_iter();
        let got = read_twice(|_| Ok(typed.next().unwrap().to_string()));
        assert_eq!(got, Err("the two entries differ".into()));
    }

    #[test]
    fn two_equal_entries_give_the_value() {
        let mut prompts = Vec::new();
        let got = read_twice(|p| {
            prompts.push(p.to_string());
            Ok("same".into())
        });
        assert_eq!(got, Ok("same".into()));
        assert_eq!(prompts, ["Value (not echoed): ", "Again: "]);
    }
}
