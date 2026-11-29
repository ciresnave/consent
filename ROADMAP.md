# consent roadmap

## R1: leave `chrono` (deadline 2026-12-17): DONE in PR, awaiting merge and publish

`chrono` is out of both crates and out of `Cargo.lock` (`lane-state` 0.36.2 is jiff-only); the
`RUSTSEC-2026-0543` ignore is deleted from `deny.toml`. Stored formats are unchanged (see CHANGELOG
"Unreleased"). After the PM publishes `user-request` and `with-secret`, agentlife bumps `user-request`,
deletes its bridge and its own ignore. Then delete this row.
