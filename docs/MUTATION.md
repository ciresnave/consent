# Mutation record

## 2026-12-25: listed, not run

`cargo mutants --list --workspace` (cargo-mutants 27.1.0, at `ea26f07` plus this branch) over the
approval and with-secret paths lists **738** mutants. Nothing has been run: the build queue was full.

| File | Mutants |
|---|---|
| `user-request/src/store.rs` | 407 |
| `user-request/src/request.rs` | 130 |
| `user-request/src/store/pending.rs` | 74 |
| `with-secret/src/main.rs` | 67 |
| `with-secret/src/run.rs` | 29 |
| `user-request/src/channel.rs` | 27 |
| `user-request/src/presence.rs` | 4 |

Order when the queue allows: the hand breaks on the security claims in [`CLAIMS.md`](CLAIMS.md)
first (known-bad first), then `run.rs`, `channel.rs`, `pending.rs`, `store.rs`, `request.rs`. A
timeout stays unconfirmed until rerun alone.
