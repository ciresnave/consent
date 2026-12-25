# Mutation record

## 2026-12-25: listed, not run

`cargo mutants --list --workspace` (cargo-mutants 27.1.0, at `ea26f07` plus this branch) over the
approval and with-secret paths lists **738** mutants. No mutant has been run: the build queue was full.

| File | Mutants |
|---|---|
| `user-request/src/store.rs` | 407 |
| `user-request/src/request.rs` | 130 |
| `user-request/src/store/pending.rs` | 74 |
| `with-secret/src/main.rs` | 67 |
| `with-secret/src/run.rs` | 29 |
| `user-request/src/channel.rs` | 27 |
| `user-request/src/presence.rs` | 4 |

The 23 hand breaks in [`CLAIMS.md`](CLAIMS.md) have run (all red). Order when the queue allows: `run.rs`, `channel.rs`, `pending.rs`, `store.rs`, `request.rs`. A
timeout stays unconfirmed until rerun alone.
