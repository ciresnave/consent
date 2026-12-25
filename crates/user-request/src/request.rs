// SPDX-License-Identifier: MIT OR Apache-2.0
//! What is asked, by whom, and for how long it may be granted.
//!
//! ⚠️ PM condition (a), 2026-10-04: the kinds are COMPILED IN. `KindId` is a
//! closed enum, and each kind's maximum grant is decided here, so no lane can
//! define a kind with a larger maximum. The kinds that can be granted
//! FOREVER are listed in the crate README; a test keeps the two in step.

use jiff::tz::TimeZone;
use jiff::{SignedDuration, Timestamp, ZonedDateTime};
use serde::{Deserialize, Serialize};

/// Who is asking. ⚠️ The caller takes it from the OS process table and
/// lane-state files, never from an argument (with-secret's `identity.rs`).
/// Moved unchanged from with-secret, which re-exports it: its approval cache
/// signs this exact serialised shape.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Requester {
    pub role: String,
    pub session_id: String,
    pub claude_pid: u32,
    pub claude_start_secs: u64,
    pub managed: bool,
}

/// The longest grant a kind allows.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MaxGrant {
    /// No later than the next local midnight (with-secret's ruling for
    /// secrets: "an approval now isn't still valid tomorrow").
    UntilLocalMidnight,
    /// No longer than this from the moment it is shown.
    For(SignedDuration),
    /// Any stated end, however far, but never forever.
    Finite,
    /// Anything, including forever.
    Forever,
    /// One use, spent when the approved action runs: no length at all.
    OneUse,
}

/// Whether an approval belongs to the asking process only, or to anyone.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Scope {
    /// One requester (role, session, process); a lane restart voids it.
    ThisRequester,
    /// Any requester.
    AnyRequester,
}

/// The closed set of request kinds.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub enum KindId {
    /// with-secret: release one secret to one command.
    Secret,
    /// lane-restart: auto-answer a lane's startup dialog without asking.
    LaneDialogBypass,
    /// agentlife: restore the fleet from ONE frozen plan, once (board 150,
    /// CireSnave 2026-10-08: "One-shot."). Spent when the restore runs.
    RestorePlan,
    /// secretant: write ONE named secret into ONE file, once (board 498 A,
    /// CireSnave 2026-11-24). The subject is `NAME -> PATH` (never a value).
    /// Spent before the write; a crash needs a fresh approval.
    SecretPlacement,
    /// secretant: run ONE command with ONE secret in its environment, once.
    /// The subject is `NAME run [ARGV...]`, the FULL argv shown whole, because
    /// the command is the risk (a secret handed to the wrong program is
    /// leaked). Per call: no pre-approved argv. Spent before the command starts.
    SecretRun,
}

impl KindId {
    /// Every kind, for checks that must cover all of them. ⚠️ A public
    /// array: growing it (3 to 4 for `SecretPlacement`, 4 to 5 for `SecretRun`) is a breaking change.
    pub const ALL: [KindId; 5] = [
        KindId::Secret,
        KindId::LaneDialogBypass,
        KindId::RestorePlan,
        KindId::SecretPlacement,
        KindId::SecretRun,
    ];

    pub fn name(self) -> &'static str {
        match self {
            KindId::Secret => "use a secret",
            KindId::LaneDialogBypass => "auto-answer a lane startup dialog",
            KindId::RestorePlan => "restore lanes",
            KindId::SecretPlacement => "place a secret in a file",
            KindId::SecretRun => "run a command with a secret",
        }
    }

    pub fn max(self) -> MaxGrant {
        match self {
            // board 134 (CireSnave, 2026-10-07): the requester states how
            // long, the person sees the end (loudly when past today) and may
            // refuse. A stated length, never forever (PM ruling on #115 M4)
            KindId::Secret => MaxGrant::Finite,
            KindId::LaneDialogBypass => MaxGrant::Forever,
            KindId::RestorePlan => MaxGrant::OneUse,
            KindId::SecretPlacement => MaxGrant::OneUse,
            KindId::SecretRun => MaxGrant::OneUse,
        }
    }

    pub fn scope(self) -> Scope {
        match self {
            KindId::Secret => Scope::ThisRequester,
            KindId::LaneDialogBypass => Scope::AnyRequester,
            // The plan hash is the binding, not the process: a restore after a
            // reboot is asked for by a NEW agentlife process, and that is the
            // case this kind exists for.
            KindId::RestorePlan => Scope::AnyRequester,
            // The asking process is the binding: a placement is for the
            // session that asked, and a restart voids it.
            KindId::SecretPlacement => Scope::ThisRequester,
            // Same binding: the session that asked, and a restart voids it.
            KindId::SecretRun => Scope::ThisRequester,
        }
    }
}

/// The longest a lane name or dialog id in a lane-dialog subject may be.
pub const MAX_LANE_DIALOG_PART_CHARS: usize = 64;

fn plain_part(p: &str) -> bool {
    !p.is_empty()
        && p.chars().count() <= MAX_LANE_DIALOG_PART_CHARS
        && p.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
}

/// The subject of a `LaneDialogBypass` request: ONE lane's ONE dialog (PM
/// ruling on user-request #5, 2026-10-08: a FOREVER grant is the narrowest
/// thing that works, so it never covers every lane). The person is shown it
/// whole. Both parts are plain (no quote or comma), so neither can forge the
/// other.
pub fn lane_dialog_subject(lane: &str, dialog: &str) -> Result<String, String> {
    if !plain_part(lane) || !plain_part(dialog) {
        return Err(format!(
            "lane and dialog must each be 1 to {MAX_LANE_DIALOG_PART_CHARS} characters of letters, digits, '-', '_' or '.'"
        ));
    }
    Ok(format!("lane '{lane}', dialog '{dialog}'"))
}

/// The (lane, dialog) a subject names, if it is exactly the shape
/// `lane_dialog_subject` makes.
pub fn parse_lane_dialog_subject(subject: &str) -> Option<(&str, &str)> {
    let rest = subject.strip_prefix("lane '")?.strip_suffix("'")?;
    let (lane, dialog) = rest.split_once("', dialog '")?;
    (plain_part(lane) && plain_part(dialog)).then_some((lane, dialog))
}

/// The longest a plan hash in a restore-plan subject may be (a SHA-256 in hex
/// is 64; room is left for a longer digest).
pub const MAX_PLAN_HASH_CHARS: usize = 128;

/// Lowercase only: the store compares subjects case-folded, so two hashes that
/// differ only by case would otherwise be the same plan to `find` and `spend`
/// but different to `bound_hash`.
fn plain_hash(h: &str) -> bool {
    !h.is_empty()
        && h.chars().count() <= MAX_PLAN_HASH_CHARS
        && h.chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '-' | '_' | '.'))
}

/// The subject of a `RestorePlan` request: the hash of ONE frozen plan (each
/// agent's id/name, cwd and rebuilt argv, permission mode included). The
/// person is shown it whole, and the pending request's `bound_hash` must be
/// the same string, so a plan that changed afterwards voids the request.
pub fn restore_plan_subject(plan_hash: &str) -> Result<String, String> {
    if !plain_hash(plan_hash) {
        return Err(format!(
            "a plan hash is 1 to {MAX_PLAN_HASH_CHARS} characters of lowercase letters, digits, '-', '_' or '.'"
        ));
    }
    Ok(format!("plan {plan_hash}"))
}

/// The plan hash a subject names, if it is exactly the shape
/// `restore_plan_subject` makes.
pub fn parse_restore_plan_subject(subject: &str) -> Option<&str> {
    subject.strip_prefix("plan ").filter(|h| plain_hash(h))
}

/// The longest a whole subject may be. `prompt_text` clips a subject past
/// this, and a placement subject must be shown whole, so a longer one is
/// REFUSED, never clipped.
pub const MAX_SUBJECT_CHARS: usize = 200;

/// A path characters that the prompt would alter, quote or that could end a
/// quoted display: none is allowed. `clean` leaves a string unchanged only
/// when it has no control or invisible character.
fn plain_path(p: &str) -> bool {
    if p.is_empty()
        || crate::channel::clean(p) != p
        || p.trim() != p
        || p.chars()
            .any(|c| matches!(c, '"' | '\'' | '`' | '<' | '>' | '|' | '?' | '*'))
    {
        return false;
    }
    let (sep, rest) = if let Some(rest) = p.strip_prefix('/') {
        ('/', rest)
    } else {
        let b = p.as_bytes();
        // X:\rest, a drive letter and backslashes only
        if b.len() > 3 && b[0].is_ascii_alphabetic() && b[1] == b':' && b[2] == b'\\' {
            ('\\', &p[3..])
        } else {
            return false;
        }
    };
    if sep == '\\' && p.contains('/') {
        return false;
    }
    if sep == '/' && p.contains('\\') {
        return false;
    }
    // no empty, `.` or `..` component, no trailing separator, and no stray
    // `:` (a Windows alternate data stream) after the drive
    !rest.is_empty()
        && !rest.contains(':')
        && rest
            .split(sep)
            .all(|c| !c.is_empty() && c != "." && c != "..")
}

/// The subject of a `SecretPlacement` request: `NAME -> PATH`, the secret's
/// name and the ONE absolute file it may be written to, never a value. The
/// path is compared EXACTLY (see `normal_subject`). Refused, never clipped,
/// when the whole subject would pass `MAX_SUBJECT_CHARS`.
pub fn secret_placement_subject(name: &str, path: &str) -> Result<String, String> {
    let s = format!("{name} -> {path}");
    if parse_secret_placement_subject(&s).is_none() {
        return Err(format!(
            "a placement is `NAME -> PATH`: NAME 1 to {MAX_LANE_DIALOG_PART_CHARS} characters of letters, digits, '-', '_' or '.'; PATH absolute (/x or X:\\x), no '.' or '..' component, no quote, control or invisible character, and the whole subject at most {MAX_SUBJECT_CHARS} characters"
        ));
    }
    Ok(s)
}

/// The (name, path) a subject names, if it is exactly the shape
/// `secret_placement_subject` makes: ONE strict parser.
pub fn parse_secret_placement_subject(subject: &str) -> Option<(&str, &str)> {
    if subject.chars().count() > MAX_SUBJECT_CHARS {
        return None;
    }
    let (name, path) = subject.split_once(" -> ")?;
    (plain_part(name) && plain_path(path)).then_some((name, path))
}

/// The subject of a `SecretRun` request: `NAME run ARGV`, the secret's name
/// and the FULL argv of the ONE command it goes to, as a compact JSON array of
/// strings (`["psql","-f","seed.sql"]`), so every argument's edges are
/// unambiguous. Never a value. Refused, never clipped, when the whole subject
/// would pass `MAX_SUBJECT_CHARS`, or when any argument holds a control or
/// invisible character.
pub fn secret_run_subject(name: &str, argv: &[&str]) -> Result<String, String> {
    let s = format!(
        "{name} run {}",
        serde_json::to_string(argv).map_err(|e| e.to_string())?
    );
    if parse_secret_run_subject(&s).is_none() {
        return Err(format!(
            "a run is `NAME run [\"cmd\",\"arg\"...]`: NAME 1 to {MAX_LANE_DIALOG_PART_CHARS} characters of letters, digits, '-', '_' or '.'; a non-empty argv whose program is not empty, no control or invisible character in any argument, and the whole subject at most {MAX_SUBJECT_CHARS} characters"
        ));
    }
    Ok(s)
}

/// The (name, argv) a subject names, if it is exactly the shape
/// `secret_run_subject` makes: ONE strict parser. The argv must re-serialise
/// to the very text shown, so no second spelling of the same command exists.
pub fn parse_secret_run_subject(subject: &str) -> Option<(&str, Vec<String>)> {
    if subject.chars().count() > MAX_SUBJECT_CHARS {
        return None;
    }
    let (name, json) = subject.split_once(" run ")?;
    if !plain_part(name) {
        return None;
    }
    let argv: Vec<String> = serde_json::from_str(json).ok()?;
    if argv.first().is_none_or(|p| p.is_empty())
        || argv.iter().any(|a| crate::channel::clean(a) != *a)
        || serde_json::to_string(&argv).ok()? != json
    {
        return None;
    }
    Some((name, argv))
}

/// What the approver grants. A request-side choice: once approved, what is
/// kept is the ABSOLUTE end the person was shown (`Approval::expires_at`),
/// never this relative form.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Grant {
    /// For this long (seconds) from the moment it is shown.
    For { secs: i64 },
    /// Until this moment.
    Until(Timestamp),
    /// Until revoked.
    Forever,
    /// Once: spent when the approved action runs. Not a length.
    OneUse,
}

/// A grant whose end cannot be represented (a `For` that overflows).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Unrepresentable;

impl Grant {
    /// Whole seconds; a sub-second remainder is dropped.
    pub fn for_duration(d: SignedDuration) -> Self {
        Grant::For { secs: d.as_secs() }
    }

    /// When it ends if shown at `now`: `Ok(None)` for NO END, which is both
    /// `Forever` and `OneUse` (a one-use grant is spent, not timed out): tell
    /// them apart by the variant, or by `KindId::max()`, never by `None`
    /// alone. Checked: a
    /// `For` too large to add is `Err`, never a panic.
    pub fn end_at(&self, now: Timestamp) -> Result<Option<Timestamp>, Unrepresentable> {
        match self {
            Grant::For { secs } => now
                .checked_add(SignedDuration::from_secs(*secs))
                .map(Some)
                .map_err(|_| Unrepresentable),
            Grant::Until(t) => Ok(Some(*t)),
            Grant::Forever | Grant::OneUse => Ok(None),
        }
    }

    /// Is it within `max`, shown at `now` (`now`'s time zone decides
    /// midnight)? A grant that ends before it starts, or whose end cannot
    /// be represented, is never within.
    pub fn within(&self, max: MaxGrant, now: &ZonedDateTime) -> bool {
        // One use has no end to compare: it fits a one-use kind and nothing
        // else, and a one-use kind takes nothing but one use (a length, a date
        // or forever is refused, never clamped).
        if matches!(self, Grant::OneUse) || max == MaxGrant::OneUse {
            return matches!(self, Grant::OneUse) && max == MaxGrant::OneUse;
        }
        let utc = now.timestamp();
        let Ok(end) = self.end_at(utc) else {
            return false;
        };
        if end.is_some_and(|e| e <= utc) {
            return false;
        }
        match (max, end) {
            (MaxGrant::Forever, _) => true,
            // handled above; a length is never one use
            (MaxGrant::OneUse, _) => false,
            (MaxGrant::Finite, end) => end.is_some(),
            (_, None) => false,
            (MaxGrant::For(d), Some(e)) => utc.checked_add(d).is_ok_and(|m| e <= m),
            (MaxGrant::UntilLocalMidnight, Some(e)) => e <= next_local_midnight(now),
        }
    }

    /// One line for the person, never clipped, naming the absolute end.
    /// FOREVER is loud on purpose (PM condition: Forever grants are shown in
    /// a distinct, loud form).
    pub fn describe(&self, now: Timestamp) -> String {
        if matches!(self, Grant::OneUse) {
            return "one use".to_string();
        }
        let local = |t: Timestamp| {
            t.to_zoned_datetime(TimeZone::system())
                .strftime("%Y-%m-%d %H:%M:%S %Z")
                .to_string()
        };
        let text = match (self, self.end_at(now)) {
            (_, Err(_)) => "an impossible duration (refused)".to_string(),
            (_, Ok(None)) => "*** FOREVER (until revoked) ***".to_string(),
            (Grant::For { secs }, Ok(Some(end))) => {
                let (h, m, s) = (secs / 3600, (secs % 3600) / 60, secs % 60);
                format!("for {h}h {m:02}m {s:02}s, until {}", local(end))
            }
            (_, Ok(Some(end))) => format!("until {}", local(end)),
        };
        // board 134: an end past today is never approved by habit
        match self.end_at(now) {
            Ok(Some(end))
                if end > next_local_midnight(&now.to_zoned_datetime(TimeZone::system())) =>
            {
                format!("*** LONGER THAN TODAY: {text} ***")
            }
            _ => text,
        }
    }
}

/// The next local midnight after `now`, in UTC.
///
/// ⚠️ On a day whose midnight does not exist locally (a DST gap at midnight,
/// e.g. Beirut, Santiago), this is the first valid instant after it, found
/// within three hours; failing that, `now + 1h` - SHORT, never long, the
/// same direction as with-secret's `approval::expiry` (review of #1: an
/// earlier fallback read local midnight as UTC and could run 3h late).
pub fn next_local_midnight(now: &ZonedDateTime) -> Timestamp {
    // `jiff` resolves a wall-clock time inside a gap by moving it FORWARD by
    // the gap's length ("compatible" disambiguation), so a midnight that does
    // not exist becomes the first real instant of the day, never later than
    // the day's true start (same direction as the old three-hour search).
    now.date()
        .tomorrow()
        .ok()
        .and_then(|d| d.to_zoned_datetime(now.time_zone().clone()).ok())
        .map(|z| z.timestamp())
        .or_else(|| {
            now.timestamp()
                .checked_add(SignedDuration::from_hours(1))
                .ok()
        })
        .unwrap_or(now.timestamp())
}

/// One request to one person.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Request {
    pub kind: KindId,
    /// What it is about: a secret's name, a dialog handler's id, a plan hash.
    pub subject: String,
    /// What the person is shown about it (cleaned and clipped in the prompt).
    pub summary: String,
    pub requester: Requester,
    /// Why, in the requester's words (cleaned and clipped in the prompt).
    pub reason: String,
    /// Only a secret request fills this: the lanes the entry allows, shown in
    /// the prompt after Duration. Informational, not part of any proof. Left
    /// out of the serialised form when absent, so other kinds' shape is
    /// unchanged.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allowed_lanes: Option<Vec<String>>,
}

impl Request {
    /// Is the subject one this kind accepts? A `LaneDialogBypass` must name a
    /// lane, a `RestorePlan` one plan; other kinds take any subject.
    pub fn check_subject(&self) -> Result<(), String> {
        match self.kind {
            KindId::LaneDialogBypass if parse_lane_dialog_subject(&self.subject).is_none() => {
                Err("a lane dialog request must name one lane and one dialog".into())
            }
            KindId::RestorePlan if parse_restore_plan_subject(&self.subject).is_none() => {
                Err("a restore request must name one plan (subject 'plan <hash>')".into())
            }
            KindId::SecretPlacement if parse_secret_placement_subject(&self.subject).is_none() => {
                Err("a placement request must be 'NAME -> PATH' (absolute path, at most 200 characters)".into())
            }
            KindId::SecretRun if parse_secret_run_subject(&self.subject).is_none() => {
                Err("a run request must be 'NAME run [\"cmd\",\"arg\"...]' (full argv, at most 200 characters)".into())
            }
            _ => Ok(()),
        }
    }
}

/// What an approval grants, with the ABSOLUTE end the person was shown, so
/// a later wait (or a store) can never stretch it.
///
/// `#[non_exhaustive]`: code outside the crate can read every field but cannot
/// write an `Approval` literal, so an approval can only come from a channel
/// (audit 2026-10-18, finding 1). ⚠️ The serde impls remain for the store's
/// own file; deserialising one by hand is still possible.
///
/// ```compile_fail
/// use user_request::{Approval, KindId, Requester};
/// let who = Requester { role: "r".into(), session_id: "s".into(), claude_pid: 1,
///     claude_start_secs: 1, managed: true };
/// let _forged = Approval { kind: KindId::Secret, subject: "S".into(), requester: who,
///     approved_at: jiff::Timestamp::now(), expires_at: None };
/// ```
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct Approval {
    pub kind: KindId,
    pub subject: String,
    pub requester: Requester,
    pub approved_at: Timestamp,
    /// `None` for forever.
    pub expires_at: Option<Timestamp>,
}

#[cfg(feature = "test-support")]
impl Approval {
    /// An approval no person gave. Only with the `test-support` feature.
    pub fn for_test(
        kind: KindId,
        subject: &str,
        requester: Requester,
        approved_at: Timestamp,
        expires_at: Option<Timestamp>,
    ) -> Self {
        Self {
            kind,
            subject: subject.into(),
            requester,
            approved_at,
            expires_at,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use jiff::civil::date;

    fn utc(y: i16, mo: i8, d: i8, h: i8, mi: i8) -> Timestamp {
        date(y, mo, d)
            .at(h, mi, 0, 0)
            .in_tz("UTC")
            .unwrap()
            .timestamp()
    }

    fn hours(n: i64) -> SignedDuration {
        SignedDuration::from_hours(n)
    }

    fn secs(n: i64) -> SignedDuration {
        SignedDuration::from_secs(n)
    }

    /// 2026-10-07 h:m in Phoenix (UTC-7, no DST), host time zone irrelevant.
    fn at(h: i8, m: i8) -> ZonedDateTime {
        date(2026, 10, 7)
            .at(h, m, 0, 0)
            .in_tz("America/Phoenix")
            .unwrap()
    }

    #[test]
    fn next_local_midnight_is_in_the_given_time_zone() {
        assert_eq!(next_local_midnight(&at(18, 0)), utc(2026, 10, 8, 7, 0));
    }

    /// Review C1: midnight does not exist in Beirut on 2026-03-29 (clocks go
    /// 00:00 EET -> 01:00 EEST). The day starts at 22:00Z, not 3h later.
    #[test]
    fn a_dst_gap_midnight_is_the_first_real_instant_of_the_day() {
        // jiff's bundled zone database knows the real rule (the chrono build
        // needed a hand-made zone because chrono-tz is unmaintained).
        let now = date(2026, 3, 28)
            .at(20, 0, 0, 0)
            .in_tz("Asia/Beirut")
            .unwrap();
        assert_eq!(next_local_midnight(&now), utc(2026, 3, 28, 22, 0));
        // control: the gap is real, 00:00 on the 29th does not exist locally
        let wall = date(2026, 3, 29)
            .at(0, 30, 0, 0)
            .in_tz("Asia/Beirut")
            .unwrap();
        assert_eq!(wall.hour(), 1, "a nonexistent 00:30 reads as 01:30");
        // and a midnight maximum cannot outlive it
        let max = MaxGrant::UntilLocalMidnight;
        assert!(Grant::for_duration(hours(4)).within(max, &now));
        assert!(!Grant::for_duration(hours(4) + secs(1)).within(max, &now));
    }

    /// Review C1, the western case: Santiago's 2026-09-06 midnight is a gap
    /// too (00:00 -04 -> 01:00 -03). The old fallback made it 20:00 local
    /// the evening before.
    #[test]
    fn a_dst_gap_west_of_utc_is_not_hours_early() {
        let now = date(2026, 9, 5)
            .at(18, 0, 0, 0)
            .in_tz("America/Santiago")
            .unwrap();
        assert_eq!(next_local_midnight(&now), utc(2026, 9, 6, 4, 0));
    }

    /// Board 134 (CireSnave, 2026-10-07): the requester states how long, the
    /// person sees it and may refuse; a secret has no compiled cap.
    #[test]
    fn a_secret_may_be_any_finite_length_but_never_forever() {
        // PM ruling on #115 M4 (2026-10-07): "as long of a time as it wants"
        // is a stated length; FOREVER is something CireSnave did not choose
        let now = at(18, 0);
        let max = KindId::Secret.max();
        assert_eq!(max, MaxGrant::Finite);
        assert!(Grant::Until(now.timestamp() + hours(87600)).within(max, &now));
        assert!(Grant::for_duration(hours(720)).within(max, &now));
        assert!(!Grant::Forever.within(max, &now));
        // control: the dialog bypass still may be forever
        assert!(Grant::Forever.within(KindId::LaneDialogBypass.max(), &now));
    }

    /// The midnight maximum still works for any kind that uses it.
    #[test]
    fn an_until_midnight_maximum_stops_at_midnight() {
        let now = at(18, 0);
        let max = MaxGrant::UntilLocalMidnight;
        let midnight = utc(2026, 10, 8, 7, 0);
        assert!(Grant::Until(midnight).within(max, &now));
        assert!(!Grant::Until(midnight + secs(1)).within(max, &now));
        assert!(!Grant::Forever.within(max, &now));
    }

    #[test]
    fn a_dialog_bypass_may_be_granted_forever() {
        assert!(Grant::Forever.within(KindId::LaneDialogBypass.max(), &at(9, 0)));
    }

    #[test]
    fn a_for_maximum_is_measured_from_the_moment_of_showing() {
        let now = at(9, 0);
        let max = MaxGrant::For(hours(1));
        let utc = now.timestamp();
        assert!(Grant::for_duration(hours(1)).within(max, &now));
        assert!(!Grant::for_duration(hours(1) + secs(1)).within(max, &now));
        assert!(Grant::Until(utc + hours(1)).within(max, &now));
        assert!(!Grant::Until(utc + hours(2)).within(max, &now));
        assert!(!Grant::Forever.within(max, &now));
    }

    #[test]
    fn a_grant_that_ends_before_it_starts_is_never_within() {
        let now = at(9, 0);
        let past = now.timestamp() - secs(60);
        assert!(!Grant::Until(past).within(MaxGrant::Forever, &now));
        assert!(!Grant::For { secs: 0 }.within(MaxGrant::Forever, &now));
        assert!(!Grant::For { secs: -60 }.within(MaxGrant::Forever, &now));
    }

    /// Review I1: these panicked before.
    #[test]
    fn an_unrepresentable_grant_is_refused_not_a_panic() {
        let now = at(9, 0);
        for secs in [i64::MAX, 9_000_000_000_000, i64::MIN] {
            let g = Grant::For { secs };
            assert_eq!(g.end_at(now.timestamp()), Err(Unrepresentable));
            assert!(!g.within(MaxGrant::Forever, &now), "{secs}");
            assert!(g.describe(now.timestamp()).contains("impossible"));
        }
    }

    #[test]
    fn end_of_each_grant() {
        let now = at(9, 0).timestamp();
        assert_eq!(
            Grant::for_duration(hours(1)).end_at(now),
            Ok(Some(now + hours(1)))
        );
        assert_eq!(Grant::Until(now).end_at(now), Ok(Some(now)));
        assert_eq!(Grant::Forever.end_at(now), Ok(None));
    }

    #[test]
    fn forever_is_described_loudly_and_nothing_else_is() {
        let now = at(9, 0).timestamp();
        assert!(Grant::Forever.describe(now).contains("FOREVER"));
        for g in [
            Grant::for_duration(hours(1)),
            Grant::Until(now + hours(9600)),
        ] {
            let d = g.describe(now);
            assert!(d.contains("until") && !d.contains("FOREVER"), "{d}");
        }
    }

    /// Board 134: an end after the next local midnight is described in a
    /// loud, distinct form; one within today is not.
    #[test]
    fn an_end_after_today_is_described_loudly() {
        let now = at(9, 0).timestamp();
        for g in [
            Grant::for_duration(hours(20)),
            Grant::Until(now + hours(72)),
        ] {
            assert!(
                g.describe(now).contains("*** LONGER THAN TODAY"),
                "{}",
                g.describe(now)
            );
        }
        for g in [Grant::for_duration(hours(1)), Grant::Until(now + hours(2))] {
            assert!(
                !g.describe(now).contains("LONGER THAN TODAY"),
                "{}",
                g.describe(now)
            );
        }
        assert!(!Grant::Forever.describe(now).contains("LONGER THAN TODAY"));
    }

    #[test]
    fn short_grants_show_their_seconds() {
        let now = at(9, 0).timestamp();
        assert!(Grant::For { secs: 59 }.describe(now).contains("0h 00m 59s"));
    }

    /// PM condition (a): the README lists exactly the kinds that can be
    /// granted forever.
    #[test]
    fn the_readme_lists_exactly_the_forever_kinds() {
        let readme = include_str!("../README.md");
        let section = readme
            .split("### Kinds that can be granted forever")
            .nth(1)
            .expect("README section")
            .split("\n## ")
            .next()
            .unwrap();
        for k in KindId::ALL {
            let listed = section.contains(&format!("`{k:?}`"));
            assert_eq!(listed, k.max() == MaxGrant::Forever, "{k:?}");
        }
    }

    // -- RestorePlan (board 150, CireSnave 2026-10-08: "One-shot.") ----------

    /// A one-shot kind has no length: not a duration, not a date, never forever.
    #[test]
    fn a_restore_plan_is_one_use_and_nothing_longer() {
        let now = at(9, 0);
        let max = KindId::RestorePlan.max();
        assert_eq!(max, MaxGrant::OneUse);
        assert!(Grant::OneUse.within(max, &now));
        assert!(!Grant::Forever.within(max, &now));
        assert!(!Grant::for_duration(secs(1)).within(max, &now));
        assert!(!Grant::Until(now.timestamp() + hours(1)).within(max, &now));
    }

    /// And a one-use grant is within no kind that is about a length: it must
    /// not slip past a `Finite` or `Forever` maximum as "no end".
    #[test]
    fn a_one_use_grant_is_not_within_any_other_kinds_maximum() {
        let now = at(9, 0);
        for max in [
            MaxGrant::Finite,
            MaxGrant::Forever,
            MaxGrant::UntilLocalMidnight,
            MaxGrant::For(hours(1)),
        ] {
            assert!(!Grant::OneUse.within(max, &now), "{max:?}");
        }
        for k in KindId::ALL
            .into_iter()
            .filter(|k| k.max() != MaxGrant::OneUse)
        {
            assert!(!Grant::OneUse.within(k.max(), &now), "{k:?}");
        }
    }

    /// The person is shown "one use", never a time, and never FOREVER.
    #[test]
    fn a_one_use_grant_is_described_as_one_use() {
        let now = at(9, 0).timestamp();
        assert_eq!(Grant::OneUse.describe(now), "one use");
        assert_eq!(Grant::OneUse.end_at(now), Ok(None));
        // control: forever still shouts
        assert!(Grant::Forever.describe(now).contains("FOREVER"));
    }

    #[test]
    fn a_restore_plan_kind_is_listed_and_is_not_a_forever_kind() {
        assert!(KindId::ALL.contains(&KindId::RestorePlan));
        assert_ne!(KindId::RestorePlan.max(), MaxGrant::Forever);
        // the README test above keeps the forever list in step; RestorePlan
        // must not be on it
        let readme = include_str!("../README.md");
        let section = readme
            .split("### Kinds that can be granted forever")
            .nth(1)
            .unwrap()
            .split(
                "
## ",
            )
            .next()
            .unwrap();
        assert!(!section.contains("`RestorePlan`"));
    }

    /// The subject names the plan hash and nothing else, so the person sees
    /// exactly what was frozen and it can be compared with `bound_hash`.
    #[test]
    fn a_restore_plan_subject_names_one_plan_hash() {
        let h = "a".repeat(64);
        let s = restore_plan_subject(&h).unwrap();
        assert_eq!(s, format!("plan {h}"));
        assert_eq!(parse_restore_plan_subject(&s), Some(h.as_str()));
        for bad in ["", "has space", "quo'te", "comma,", "../x", "AbC", "ABC123"] {
            assert!(restore_plan_subject(bad).is_err(), "{bad:?}");
        }
        assert!(restore_plan_subject(&"a".repeat(MAX_PLAN_HASH_CHARS + 1)).is_err());
        assert!(restore_plan_subject(&"a".repeat(MAX_PLAN_HASH_CHARS)).is_ok());
        // a bare hash, or a forged second plan, is not a plan subject
        assert_eq!(parse_restore_plan_subject(&h), None);
        assert_eq!(
            parse_restore_plan_subject(&format!("plan {h} plan {h}")),
            None
        );
        assert_eq!(parse_restore_plan_subject("plan "), None);
    }

    #[test]
    fn a_restore_plan_request_must_name_a_plan() {
        let r = |subject: &str| Request {
            kind: KindId::RestorePlan,
            subject: subject.into(),
            summary: String::new(),
            requester: Requester {
                role: "agentlife".into(),
                session_id: "s".into(),
                claude_pid: 1,
                claude_start_secs: 1,
                managed: false,
            },
            reason: String::new(),
            allowed_lanes: None,
        };
        assert!(r("everything").check_subject().is_err());
        assert!(r("plan abc123").check_subject().is_ok());
    }

    /// PM ruling on user-request #5 (2026-10-08): a LaneDialogBypass grant is
    /// for ONE lane. The lane is part of the subject the person is shown.
    #[test]
    fn a_lane_dialog_subject_names_the_lane_and_the_dialog() {
        let s = lane_dialog_subject("fuel", "trust").unwrap();
        assert_eq!(s, "lane 'fuel', dialog 'trust'");
        assert_eq!(parse_lane_dialog_subject(&s), Some(("fuel", "trust")));
    }

    #[test]
    fn a_lane_dialog_subject_cannot_forge_another_lane_or_omit_it() {
        assert!(lane_dialog_subject("fuel', dialog 'x", "trust").is_err());
        assert!(lane_dialog_subject("", "trust").is_err());
        assert!(lane_dialog_subject("fuel", "").is_err());
        assert!(lane_dialog_subject(&"a".repeat(65), "trust").is_err());
        // a bare handler id (the pre-#5 subject) names no lane
        assert_eq!(parse_lane_dialog_subject("trust"), None);
        assert_eq!(
            parse_lane_dialog_subject("lane 'a', dialog 'b', dialog 'c'"),
            None
        );
    }

    #[test]
    fn only_a_lane_dialog_request_must_name_a_lane() {
        let r = |kind, subject: &str| Request {
            kind,
            subject: subject.into(),
            summary: String::new(),
            requester: Requester {
                role: "pm".into(),
                session_id: "s".into(),
                claude_pid: 1,
                claude_start_secs: 1,
                managed: true,
            },
            reason: String::new(),
            allowed_lanes: None,
        };
        assert!(r(KindId::LaneDialogBypass, "trust")
            .check_subject()
            .is_err());
        assert!(r(KindId::LaneDialogBypass, "lane 'fuel', dialog 'trust'")
            .check_subject()
            .is_ok());
        assert!(r(KindId::Secret, "TJ_DB").check_subject().is_ok());
    }

    // -- SecretPlacement (board 498 A, CireSnave 2026-11-24) ------------------

    #[test]
    fn a_placement_is_one_use_this_requester_and_not_forever() {
        let k = KindId::SecretPlacement;
        assert_eq!(k.max(), MaxGrant::OneUse);
        assert_eq!(k.scope(), Scope::ThisRequester);
        assert!(KindId::ALL.contains(&k));
        assert!(!Grant::Forever.within(k.max(), &at(9, 0)));
        assert!(Grant::OneUse.within(k.max(), &at(9, 0)));
    }

    /// ⚠️ `ALL` is a public array: its length is part of the API (3 to 4 is
    /// the 0.17.0 break). A new kind must change this, and the README list.
    #[test]
    fn the_kind_list_is_the_five_the_readme_names() {
        assert_eq!(KindId::ALL.len(), 5);
        let readme = include_str!("../README.md");
        for k in KindId::ALL {
            assert!(readme.contains(&format!("`{k:?}`")), "README omits {k:?}");
        }
        // the forever list names only forever kinds, and SecretPlacement is not one
        let section = readme
            .split("### Kinds that can be granted forever")
            .nth(1)
            .unwrap()
            .split("\n## ")
            .next()
            .unwrap();
        assert!(!section.contains("`SecretPlacement`"));
        assert!(!section.contains("`SecretRun`"));
    }

    // -- SecretRun (secretant run_with_secret, pm-platform TASK 2026-12-19) ---

    #[test]
    fn a_run_is_one_use_this_requester_and_not_forever() {
        let k = KindId::SecretRun;
        assert_eq!(k.max(), MaxGrant::OneUse);
        assert_eq!(k.scope(), Scope::ThisRequester);
        assert!(KindId::ALL.contains(&k));
        assert!(!Grant::Forever.within(k.max(), &at(9, 0)));
        assert!(!Grant::for_duration(secs(60)).within(k.max(), &at(9, 0)));
        assert!(Grant::OneUse.within(k.max(), &at(9, 0)));
        assert_eq!(serde_json::to_string(&k).unwrap(), "\"SecretRun\"");
    }

    #[test]
    fn a_run_subject_shows_the_whole_argv_and_has_one_spelling() {
        let s = secret_run_subject("TJ_DB", &["psql", "-f", "seed sql", "a\"b\\c"]).unwrap();
        assert_eq!(s, r#"TJ_DB run ["psql","-f","seed sql","a\"b\\c"]"#);
        let (n, argv) = parse_secret_run_subject(&s).unwrap();
        assert_eq!((n, argv.len()), ("TJ_DB", 4));
        assert_eq!(argv[3], "a\"b\\c");
        // the same argv with another command is another subject
        assert_ne!(
            s,
            secret_run_subject("TJ_DB", &["psql", "-f", "other"]).unwrap()
        );
        for bad in [
            "TJ_DB run []",               // no command
            "TJ_DB run [\"\"]",           // empty program
            "TJ_DB run [ \"psql\" ]",     // not the compact spelling
            "TJ_DB run [\"ps\\u0071l\"]", // escaped spelling of the same text
            "TJ_DB run [\"a\\nb\"]",      // control character
            "TJ_DB run [\"a\\u202eb\"]",  // bidi override
            "TJ_DB run [\"a\",1]",        // not all strings
            "TJ_DB run \"psql\"",         // not an array
            "TJ DB run [\"psql\"]",       // name has a space
            "TJ_DB [\"psql\"]",           // no `run`
            "TJ_DB run [\"psql\"] x",     // trailing text
        ] {
            assert!(parse_secret_run_subject(bad).is_none(), "{bad:?}");
        }
        assert!(secret_run_subject("TJ_DB", &[]).is_err());
        assert!(secret_run_subject("TJ_DB", &["a\nb"]).is_err());
    }

    /// REFUSED, never clipped: the prompt clips at 200, a command is shown whole.
    #[test]
    fn a_run_subject_over_the_cap_is_refused_and_at_the_cap_is_whole() {
        let head = "T run [\"";
        let tail = "\"]";
        let room = MAX_SUBJECT_CHARS - head.len() - tail.len();
        let at_cap = format!("{head}{}{tail}", "a".repeat(room));
        assert_eq!(at_cap.chars().count(), MAX_SUBJECT_CHARS);
        assert!(parse_secret_run_subject(&at_cap).is_some());
        assert!(
            parse_secret_run_subject(&format!("{head}{}{tail}", "a".repeat(room + 1))).is_none()
        );
        assert!(secret_run_subject("T", &[&"a".repeat(room + 1)]).is_err());
    }

    #[test]
    fn a_run_request_is_checked_like_the_other_bound_kinds() {
        let r = |s: &str| Request {
            kind: KindId::SecretRun,
            subject: s.into(),
            summary: String::new(),
            requester: Requester {
                role: "secretant".into(),
                session_id: "s".into(),
                claude_pid: 1,
                claude_start_secs: 1,
                managed: true,
            },
            reason: String::new(),
            allowed_lanes: None,
        };
        assert!(r("TJ_DB run [\"psql\",\"-c\",\"select 1\"]")
            .check_subject()
            .is_ok());
        assert!(r("TJ_DB").check_subject().is_err());
        assert!(r("TJ_DB run [\"psql\"] ").check_subject().is_err());
    }

    /// An older reader (three kinds) cannot parse a stored `SecretPlacement`:
    /// serde refuses an unknown variant, so such a reader fails closed rather
    /// than reading it as some other kind. `OldKindId` is the pre-0.17 enum.
    #[test]
    fn an_old_reader_fails_closed_on_the_new_kind() {
        #[derive(Debug, Deserialize)]
        #[allow(dead_code)]
        enum OldKindId {
            Secret,
            LaneDialogBypass,
            RestorePlan,
        }
        for k in ["Secret", "LaneDialogBypass", "RestorePlan"] {
            assert!(serde_json::from_str::<OldKindId>(&format!("\"{k}\"")).is_ok());
        }
        let new = serde_json::to_string(&KindId::SecretPlacement).unwrap();
        assert_eq!(new, "\"SecretPlacement\"");
        assert!(serde_json::from_str::<OldKindId>(&new).is_err());
    }

    #[test]
    fn a_placement_subject_is_name_arrow_absolute_path_and_nothing_else() {
        for ok in [
            "TOKEN -> /home/me/.env",
            "tok.en-1 -> C:\\Users\\me\\app\\.env",
            "T -> /a b/c d",
        ] {
            assert!(parse_secret_placement_subject(ok).is_some(), "{ok}");
            let (n, p) = parse_secret_placement_subject(ok).unwrap();
            assert_eq!(secret_placement_subject(n, p).unwrap(), ok);
        }
        for bad in [
            "TOKEN",                         // no path
            "TOKEN ->/x",                    // not the exact separator
            "TOKEN -> relative/x",           // not absolute
            "TOKEN -> /",                    // no file
            "TOKEN -> /a/../b",              // dot-dot
            "TOKEN -> /a/./b",               // dot
            "TOKEN -> /a//b",                // empty component
            "TOKEN -> /a/b/",                // trailing separator
            "TOKEN -> /a/\"b\"",             // quote
            "TOKEN -> /a/'b'",               // quote
            "TOKEN -> /a/b\n/c",             // control
            "TOKEN -> /a/b\u{202E}c",        // bidi override
            "TOKEN -> /a/b\\c",              // mixed separators
            "TOKEN -> C:/a/b",               // drive with forward slash
            "TOKEN -> C:\\a\\b:stream",      // alternate data stream
            "TOKEN -> \\\\server\\share\\f", // UNC
            "TOKEN -> /a/b ",                // trailing space
            "TO KEN -> /a",                  // name has a space
            "TOKEN -> /a -> /b -> \u{0}",    // NUL
        ] {
            assert!(parse_secret_placement_subject(bad).is_none(), "{bad:?}");
        }
    }

    /// REFUSED, never clipped: the prompt clips at 200, a placement is shown whole.
    #[test]
    fn a_placement_subject_over_the_cap_is_refused_and_at_the_cap_is_whole() {
        let prefix = "T -> /";
        let at_cap = format!("{prefix}{}", "a".repeat(MAX_SUBJECT_CHARS - prefix.len()));
        assert_eq!(at_cap.chars().count(), MAX_SUBJECT_CHARS);
        assert!(parse_secret_placement_subject(&at_cap).is_some());
        let over = format!("{at_cap}a");
        assert!(parse_secret_placement_subject(&over).is_none());
        assert!(secret_placement_subject("T", &over[5..]).is_err());
    }

    #[test]
    fn a_placement_request_is_checked_like_the_other_bound_kinds() {
        let r = |s: &str| Request {
            kind: KindId::SecretPlacement,
            subject: s.into(),
            summary: String::new(),
            requester: Requester {
                role: "secretant".into(),
                session_id: "s".into(),
                claude_pid: 1,
                claude_start_secs: 1,
                managed: true,
            },
            reason: String::new(),
            allowed_lanes: None,
        };
        assert!(r("TOKEN -> /home/me/.env").check_subject().is_ok());
        assert!(r("TOKEN").check_subject().is_err());
        assert!(r("TOKEN -> /a/../b").check_subject().is_err());
    }

    #[test]
    fn a_path_needs_a_drive_letter_a_colon_and_a_backslash() {
        assert!(plain_path("C:\\x"), "control");
        for bad in ["1:\\x", "ab\\c", "C;\\x"] {
            assert!(!plain_path(bad), "{bad}");
        }
    }

    #[test]
    fn a_duration_is_described_with_its_minutes() {
        let text = Grant::For { secs: 3723 }.describe(utc(2026, 10, 7, 12, 0));
        assert!(text.contains("1h 02m 03s"), "{text}");
    }

    #[test]
    fn an_end_exactly_at_local_midnight_is_not_longer_than_today() {
        let now = utc(2026, 10, 7, 12, 0);
        let midnight = next_local_midnight(&now.to_zoned_datetime(TimeZone::system()));
        let loud = "LONGER THAN TODAY";
        assert!(!Grant::Until(midnight).describe(now).contains(loud));
        assert!(Grant::Until(midnight + secs(1))
            .describe(now)
            .contains(loud));
    }
}
