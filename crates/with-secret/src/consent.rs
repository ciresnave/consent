// SPDX-License-Identifier: MIT OR Apache-2.0
//! The seam for asking. Item 81 (c) asked for a prompt "naming the secret,
//! the requesting lane, the command and the reason"; board 134 (CireSnave,
//! 2026-10-07) replaced it with three things: who, which secret, and how
//! long. Board 173 (CireSnave, 2026-10-12: "four things, all prompts") added
//! the requester's reason as a fourth, set apart from the three.
//!
//! The access prompt is the user-request store's
//! (`user_request::channel::prompt_text`): Who, Wants and Duration (to the
//! second, and loud past today), then `Reason given:` (the `--reason` text,
//! cleaned and clipped). The command goes to the access log, not the prompt.

pub use user_request::consent::{Consent, ConsentOutcome};

/// The prompt for changing the vault itself (`vault set`, `vault remove`).
pub fn store_prompt_text(action: &str, secret: &str) -> String {
    format!("with-secret: {action} secret {secret} in the vault?")
}

/// Only an explicit approval lets the vault change. The ask is bound to the
/// action and the secret's name, so a provider that signs (a security key)
/// signs this ask and no other.
pub fn require_approval(consent: &impl Consent, action: &str, name: &str) -> Result<(), String> {
    let binding = user_request::channel::binding_for(
        "with-secret.v1.binding",
        &[action.as_bytes(), name.as_bytes()],
    );
    let text = store_prompt_text(action, name);
    match consent.ask_bound(&text, &binding, crate::run::DEFAULT_WAIT) {
        ConsentOutcome::Approved => Ok(()),
        other => Err(format!("not {action}d: {other:?}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    struct Answers(fn() -> ConsentOutcome);
    impl Consent for Answers {
        fn ask(&self, _: &str, _: Duration) -> ConsentOutcome {
            (self.0)()
        }
    }

    #[test]
    fn only_an_approval_lets_the_vault_change() {
        assert!(require_approval(&Answers(|| ConsentOutcome::Approved), "store", "A_B").is_ok());
        for no in [
            || ConsentOutcome::Denied,
            || ConsentOutcome::TimedOut,
            || ConsentOutcome::Unavailable("none".into()),
        ] {
            assert!(require_approval(&Answers(no), "remove", "A_B").is_err());
        }
    }

    #[test]
    fn the_vault_prompt_names_the_action_and_the_secret() {
        let text = store_prompt_text("remove", "A_B");
        assert!(text.contains("remove secret A_B"), "{text}");
    }
}
