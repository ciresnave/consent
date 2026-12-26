# Mutation record

## 2026-12-25: run at `28edce9`

`cargo mutants` 27.1.0 on Windows over the approval and with-secret paths, one job, submitted once
through the build slot. The unmutated baseline was green before any mutant ran. The known-bad check
is hand break 0 in [`CLAIMS.md`](CLAIMS.md) (the lane allow-list), red on the same code.

| Listed | Caught | Missed | Unviable | Timeouts |
|---|---|---|---|---|
| 740 | 579 | 106 | 52 | 3 |

579 + 106 + 52 + 3 = 740.

The 3 timeouts are **unconfirmed** (not rerun alone): two mutants of the retry loop in `read_retry`
(`store.rs:1858`) and one in `write_atomic` (`store.rs:1978`).

Later commits, not in that run: `917b551` and the commits after it, which add tests for the survivors.

## The 106 missed

| Group | Mutants | Where |
|---|---|---|
| A test was added after the run | 64 | `store.rs`, `pending.rs`, `request.rs`, `channel.rs`, `consent.rs`, `run.rs` |
| Looks equivalent (by reading, not proven) | 10 | listed below |
| No test: the mutant waits forever | 1 | `store.rs:1756:27`, the lock's deadline guard |
| No test: needs a console, Windows Hello or the vault | 31 | `with-secret/src/main.rs` |

⚠️ Among the 31 in `main.rs`: replacing `require_hello` with `Ok(())` survives, so **no test shows
that `vault set` and `vault remove` ask for approval**. `require_approval` itself is tested; the call
from `main.rs` to it is not.

Looks equivalent:

- `request.rs:211:20` `>` to `>=`: a bare `C:\` is refused either way.
- `store.rs:80` `tier` to `None`: what the default returns.
- `store.rs:1569` head-copy guard to `false`: **wrong, not equivalent**. The lag check refuses a
  count of 0, so an empty log with a `0` head copy tells them apart.
- `store.rs:1622` and `1665` `+` to `*`: the line that is no longer skipped matches nothing.
- `store.rs:1748` `0x1 | 0x2` to `^`: the same value.
- `store.rs:1756:42`, `1858:82`, `1954:38`, `1978:38` `<` to `<=` on a clock instant.

## Rerun of the survivors, sources at `be6ce41`

`--iterate` over the 109 not caught before (106 missed, 3 timeouts). Baseline green (46s build, 16s
test).

| Run | Caught | Missed | Unviable | Timeouts |
|---|---|---|---|---|
| 109 | 61 | 44 | 0 | 4 |

61 + 44 + 4 = 109.

The 4 timeouts are detected by hang: retry loops in `read_retry`, `append` and `write_atomic` that no
longer give up. The unmutated baseline did not hang (16s of tests against a 300s limit).

The 44 missed: the 10 listed as equivalent above, `store.rs:1756:27` (waits forever), 31 in `main.rs`,
and two more:

- `store.rs:461:23`: reached only if the audit log turns unreadable between the chain check and the
  read after it. No test.
- `store.rs:1715:7`: the test's log was too long to reach the condition. Fixed in `5b2769f`.

## Third pass, at `29a3f10` plus the lock test (`3e44870`)

`--iterate` again, with `vault_ops.rs` added to the files. Baseline green (37s build, 23s test).

| Run | Caught | Missed | Unviable | Timeouts |
|---|---|---|---|---|
| 86 | 50 | 28 | 4 | 4 |

50 + 28 + 4 + 4 = 86. The 4 timeouts are the same retry loops, detected by hang (23s of tests against
a 300s limit). The 4 unviable do not compile. The test that caught each mutant is in the run's logs
(`../consent-mutants/mutants.out/log/`, not committed).

The 28 missed, each with its reason:

| Mutants | Where | Why no test catches it |
|---|---|---|
| 9 | see "Why no test can differ" below | equivalent: reasoned, not proven |
| 1 | `store.rs:1569` head-copy guard to `false` | **not** equivalent, though listed above as such; `a_zero_head_copy_matches_an_empty_log`, added after this pass, is for it |
| 1 | `store.rs:461`, the audit-log read in `Store::load` | not equivalent: it needs a fault hook that lets `check_chain` read the log and fails the read after it |
| 2 | `main.rs` `spawn_masked` to `Ok(0)`, `Ok(1)` | reached only after an approval |
| 1 | `main.rs` `read_value_from_console`, comparing the two entries | needed a console; the comparison is now `vault_ops::read_twice`, tested without one (added after this pass, not mutated since) |
| 5 | `main.rs` `read_hidden`, Windows | needs a console |
| 6 | `main.rs` `read_hidden`, Unix | not compiled in this Windows run; needs a terminal |
| 2 | `main.rs` `read_hidden`, other systems | not compiled on Windows or Linux |
| 1 | `main.rs`, the `vault remove` arm | caught by `vault_remove_without_a_name_says_so`, added after this pass |

### Why no test can differ (reasoned, not proven)

| Mutant | Reason |
|---|---|
| `request.rs:211:20` `>` to `>=` | The only new input let through is a 3-byte `X:\`. Its `rest` is empty, and `!rest.is_empty()` refuses it. |
| `store.rs:80` `Protector::tier` to `None` | The default body already returns `None`. |
| `store.rs:1622` `+` to `*` | `after_repair` is now the index of the `repaired` line, not the next one. The extra line it exposes is that `repaired` line, which the `chain-reset` filter skips. |
| `store.rs:1665` `+` to `*` | The search now starts on the `repaired` line, which is neither `untrusted` nor `chain-reset`, so the first match is the same. |
| `store.rs:1748` `0x1 \| 0x2` to `^` | The bits do not overlap: both give 3. |
| `store.rs:1756:42` `<` to `<=` | Differs only if `Instant::now()` equals the deadline exactly. The clock is read directly, so no test can arrange that, and the effect is one more 20 ms wait. |
| `store.rs:1858:82`, `1954:38`, `1978:38` `<` to `<=` | The same, with one more 50 ms retry. |

## Hidden console reader, at `9b86515`

`read_hidden` is in `with_secret::hidden` and `tests/hidden_console.rs` runs it under a
pseudo-terminal. This replaces the `read_hidden` rows of the third pass.

| Run | Listed | Caught | Missed |
|---|---|---|---|
| Windows, `hidden.rs` and `vault_ops.rs` | 20 | 12 | 8: the Unix and other-system `read_hidden`, not compiled |
| Linux (WSL), `hidden.rs` | 13 | 6 | 7: the Windows and other-system `read_hidden`, not compiled |

Between the two runs all 5 Windows and all 6 Unix mutants of `read_hidden` are caught. The 2 for
other systems are compiled on neither.

## Command

```sh
F="-f crates/with-secret/src/run.rs -f crates/with-secret/src/main.rs -f crates/with-secret/src/consent.rs \
   -f crates/user-request/src/store.rs -f crates/user-request/src/store/pending.rs \
   -f crates/user-request/src/channel.rs -f crates/user-request/src/request.rs \
   -f crates/user-request/src/presence.rs"
N=$(cargo mutants --workspace $F --list | wc -l); echo "mutants: $N"; test "$N" -gt 0 || exit 1
python C:/Projects/tools/build-slot.py -- cargo mutants --workspace $F \
  --copy-vcs true --timeout 300 --jobs 1 -o ../consent-mutants
```

- `--copy-vcs true`: `no_approval_channel_reads_a_terminal` runs `git ls-files`, so the copy needs `.git`.
- The unmutated baseline runs first (the default) and stops the run if it is red.
- Each timeout is rerun alone (`--re` with its name) before it is counted as caught.
- `-o` keeps results outside the tree. Adding `--iterate` reruns only what was not caught before.
