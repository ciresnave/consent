# consent roadmap

| Row | What | Done when |
|---|---|---|
| Linux mutation of `read_hidden` | Run `cargo mutants` on Linux over the file that holds the Unix `read_hidden`, which the Windows runs do not compile. Needs the pseudo-terminal harness (branch `audit/console-seam`). | The Unix mutants are listed (more than 0) and each is caught, or has a reason in `docs/MUTATION.md`. |
