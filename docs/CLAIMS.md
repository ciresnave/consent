# README claims census

Each claim in the three READMEs with the test that covers it, or `untested`. Short names are test
function names. Every cited test was read on 2026-12-25 to confirm it asserts its claim. A "hand break"
is the code broken on purpose; the table at the end lists the security breaks run that day.

## `README.md`

| Claim | Test |
|---|---|
| The only channel built is Windows Hello; SMS and push answer `Unavailable` | `sms_and_push_are_designed_for_but_cannot_ask_yet` |
| Both crates compile on Linux | CI jobs `rust (ubuntu-latest)`, not a test |
| Off Windows the approval never says yes | `off_windows_it_says_unavailable_never_approved`, `off_windows_without_a_provider_every_ask_is_unavailable` (compiled off Windows only) |
| with-secret stops accidental exposure, not deliberate misuse | untested (a stated limit) |
| Both crates are published to crates.io | checked by hand against the crates.io API, 2026-12-25; the README said otherwise and was fixed |
| Live Hello tests are `#[ignore]`d | `live_hello_cancel_is_denied` (needs a person; CI does not run it) |
| State lives under `%LOCALAPPDATA%\OverMind\` | `windows_keeps_localappdata_whatever_xdg_says` (user-request); untested for with-secret |
| Source byte-identical to OverMind `57fae94` | untested (history, not behaviour) |
| Both crates share one version; MSRV is checked | CI job `MSRV`; shared version untested |

## `crates/with-secret/README.md`

| Claim | Test |
|---|---|
| A secret is released only after a person approved it | `first_use_asks_and_stores_the_grant`, `denied_timed_out_and_unavailable_release_nothing` |
| A lane not on the secret's list is never prompted | `a_role_not_on_the_list_is_refused_before_any_prompt`, `an_empty_list_allows_nobody`, `removing_a_lane_beats_its_existing_grant` |
| The command's output is masked | `a_childs_output_is_masked_even_split_across_reads`; that `spawn_masked` uses it for both pipes is untested |
| Changing the vault needs approval (`set`, `remove`) | `only_an_approval_lets_the_vault_change`; that both commands call it is untested |
| `vault allow` is refused for a lane or any `claude` | `only_a_person_outside_claude_may_change_lanes`; that `allow_cmd` calls it is untested |
| Vault at rest: DPAPI with this tool's entropy; Linux keyfile tier | `a_round_trip_works_and_another_entropy_cannot_read_it` (user-request); `the_kek_is_mode_0600_and_a_loose_one_is_refused` |
| Vault directory per platform | `linux_uses_xdg_then_home_and_ignores_a_relative_xdg`, `windows_keeps_localappdata` (`with-secret/src/platform.rs`) |
| Linux approval is physical presence, else `Unavailable` | `nothing_available_or_configured_is_unavailable_never_approved`, `approved_only_when_a_provider_verified` |
| Hidden input for `vault set` | untested (needs a console) |
| No terminal `y/n` anywhere | `no_approval_channel_reads_a_terminal` and its `control_*` tests |
| `check` names the protection in use | `vault_check_names_a_non_secret_value_and_never_prints_a_value` covers the values only; the protection name is untested |
| `revoke` needs no approval | `revoke_ends_approvals_and_checks_its_arguments`, `revoke_ends_secrets_grants_in_the_store_and_nothing_else` |

## `crates/user-request/README.md`

| Claim | Test |
|---|---|
| The set of kinds is closed, five as listed | `the_kind_list_is_the_five_the_readme_names`, `the_readme_lists_exactly_the_forever_kinds` |
| A grant over its maximum is refused, never clamped | `a_grant_over_the_kinds_maximum_is_refused_without_asking`, `a_request_over_the_kinds_maximum_is_refused_before_any_prompt` |
| Secret: finite, never forever, this requester only | `a_secret_may_be_any_finite_length_but_never_forever`, `a_restarted_lane_is_asked_again` |
| Lane dialog: per lane, may be forever | `a_dialog_bypass_may_be_granted_forever`, `a_lane_dialog_grant_for_one_lane_never_answers_another_lane` |
| One-use kinds are spent once, before the action | `a_restore_approval_is_spent_by_its_first_use`, `two_openers_racing_for_one_use_approval_spend_it_exactly_once`; "before the action" is the consumer's job, untested here |
| Placement and run subjects are parsed strictly | `a_placement_subject_is_name_arrow_absolute_path_and_nothing_else`, `a_run_subject_shows_the_whole_argv_and_has_one_spelling` |
| Placement target is re-checked on disk | `a_symlinked_target_or_parent_is_refused`, `a_junctioned_parent_is_refused`, `a_different_case_spelling_is_refused`, `an_existing_target_granted_to_everyone_is_refused` |
| Prompt: who, what, duration, lanes, reason; reason cannot forge a line | `the_prompt_is_exactly_who_what_and_how_long`, `allowed_lanes_sit_after_duration_and_before_the_reason`, `a_reason_cannot_reach_the_vouched_lines`, `invisible_fillers_and_padding_cannot_fake_absence_or_a_line` |
| Who and duration are never clipped | `a_long_subject_is_clipped_and_the_duration_never_is`, `an_over_long_role_is_refused_without_asking_never_clipped` |
| Forever and past-midnight are loud | `a_forever_prompt_says_so_loudly`, `an_end_after_today_is_described_loudly` |
| Cancel denies and starts a 10 minute cooldown; timeout too | `after_a_denial_the_same_role_and_subject_cool_down`, `a_timeout_cools_down_too_but_an_approval_does_not` |
| 6 per role and 20 in all per hour; pending prompts count | `a_role_is_capped_per_rolling_hour_and_alerted_once`, `the_person_is_capped_across_every_role`, `pending_prompts_count_toward_the_cap` |
| A prompt resolves once, within 15 minutes, for what was reserved | `an_attempt_is_resolved_once`, `an_approval_must_match_its_reservation_and_becomes_a_grant`, `an_old_reservation_cannot_be_resolved` |
| `revoke --all` and `repair` end pending prompts | `repair_and_revoke_all_end_pending_reservations`, `a_revocation_while_the_person_decides_wins`; the hour of refusals after `repair`: `a_repair_after_a_lost_key_starts_over_with_the_gate_closed` |
| Ended or early-clock approvals grant nothing | `an_approval_that_ended_before_it_was_recorded_grants_nothing`, `a_grant_is_not_honoured_before_it_was_approved` |
| Alert delivery is not built | untested (a stated gap) |
| Store lock; key check; missing key fails closed | `the_lock_is_held_for_the_stores_lifetime`, `a_key_that_decrypts_to_the_wrong_bytes_trusts_nothing_and_saves_nothing`, `a_lost_key_is_not_a_fresh_install` |
| Signed files; a bad one is set aside | `a_tampered_file_is_quarantined_and_the_store_fails_closed`, `a_body_that_does_not_parse_is_set_aside` |
| Audit chain anchors integrity; untrusted fails closed; only repair restores | `an_edited_line_breaks_the_chain`, `a_whole_directory_rollback_is_untrusted`, `an_untrustworthy_store_revokes_but_only_a_repair_restores_trust` |
| Revoked grants never come back | `a_revoked_grant_never_comes_back` |
| Cut-short saves and held files are safe | `a_save_cut_short_between_the_files_is_still_ours`, `a_held_file_is_retried_and_never_recorded_as_damage`, `a_head_copy_that_lags_a_little_is_not_damage` |
| Pending requests survive restart, grant nothing, re-prompt | `a_pending_request_survives_a_restart_and_grants_nothing`, `a_restored_request_prompts_the_person_again` |
| Tampered or stale-hash pending request is voided unasked | `an_altered_pending_request_fails_closed`, `a_changed_bound_hash_voids_the_request_without_a_prompt` |
| Pending caps and duplicates | `a_role_cannot_fill_the_store_with_requests_that_never_expire` (per role; the 100 total is untested), `submitting_the_same_request_twice_keeps_one` |
| CLI: list, revoke, repair, verify; read-only commands create nothing | the tests in `tests/cli.rs`, e.g. `read_only_commands_never_create_a_store` |
| `Approval` can be forged inside a process; same-user process can forge | untested (stated limits) |

## Hand breaks, 2026-12-25: 23 run, 23 red, 0 survived

Rerun at `4f6e588` with the same result.

Run after a green `cargo test --workspace` on the same code (Windows). Each break was applied alone and
the file restored after it.

| Break | Tests red | One of them |
|---|---|---|
| known-bad: lane allow-list ignored | 3 | `a_role_not_on_the_list_is_refused_before_any_prompt` |
| env-dump command not refused | 2 | `a_dump_child_is_refused_before_the_store_or_consent` |
| gate refusal ignored (may_ask error) | 18 | `a_chain_reset_mid_session_untrusts_at_once` |
| untrusted store honours grants | 9 | `a_chain_reset_mid_session_untrusts_at_once` |
| grant honoured before approval time | 1 | `a_grant_is_not_honoured_before_it_was_approved` |
| grant of one requester covers any | 1 | `a_grant_is_found_by_kind_subject_and_scope_until_it_expires` |
| revoked grant stays active | 16 | `a_restore_approval_is_spent_by_its_first_use` |
| approval need not match reservation | 1 | `an_approval_must_match_its_reservation_and_becomes_a_grant` |
| approval time outside reservation | 2 | `an_approval_dated_outside_its_reservation_is_refused` |
| ended approval still granted | 1 | `an_approval_that_ended_before_it_was_recorded_grants_nothing` |
| reservation never expires | 1 | `an_old_reservation_cannot_be_resolved` |
| one-use approval not spent | 3 | `a_restore_approval_is_spent_by_its_first_use` |
| no denial cooldown | 5 | `cancel_refuses_and_closes_the_request` |
| no per-role cap | 3 | `a_role_is_capped_per_rolling_hour_and_alerted_once` |
| no person-wide cap | 1 | `the_person_is_capped_across_every_role` |
| altered pending request answered | 2 | `an_altered_pending_request_fails_closed` |
| changed bound_hash not voided | 2 | `a_changed_plan_voids_the_restore_request_unasked` |
| channel: over-max grant asked | 2 | `a_grant_over_the_kinds_maximum_is_refused_without_asking` |
| channel: grant ended while deciding accepted | 1 | `a_grant_that_ends_while_the_person_decides_is_refused` |
| channel: denial becomes timeout | 3 | `every_other_answer_maps_through` |
| vault set/remove need no approval | 1 | `only_an_approval_lets_the_vault_change` |
| a lane may run vault allow | 1 | `only_a_person_outside_claude_may_change_lanes` |
| child output not masked | 1 | `a_childs_output_is_masked_even_split_across_reads` |
