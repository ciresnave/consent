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

## Command for the run (not yet run)

After the approval check moved to `with-secret/src/consent.rs` the old list counted 737; that file is
added so the moved check is mutated too, giving 740.


```sh
F="-f crates/with-secret/src/run.rs -f crates/with-secret/src/main.rs -f crates/with-secret/src/consent.rs \
   -f crates/user-request/src/store.rs -f crates/user-request/src/store/pending.rs \
   -f crates/user-request/src/channel.rs -f crates/user-request/src/request.rs \
   -f crates/user-request/src/presence.rs"
N=$(cargo mutants --workspace $F --list | wc -l); echo "mutants: $N"; test "$N" -gt 0 || exit 1
python C:/Projects/tools/build-slot.py -- cargo mutants --workspace $F \
  --copy-vcs true --timeout 300 -o ../consent-mutants
```

- `--copy-vcs true`: `no_approval_channel_reads_a_terminal` runs `git ls-files`, so the copy needs `.git`.
- The unmutated baseline runs first (the default) and stops the run if it is red.
- Each timeout is rerun alone (`--re` with its name) before it is counted as caught.
- `-o` keeps results outside the tree; `--iterate` resumes after an interruption.
