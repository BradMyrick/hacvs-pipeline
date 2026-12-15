# Secrets Policy (HACVSP)

Aligned with the Kodr personal hard rules. Non-negotiable.

## Storage
- Engagement secrets live in `engagements/<slug>/.env`: created 0600 from
  `.env.example`, **gitignored** (root `.gitignore` enforces).
- Secret names only in logs and ledgers. A rendered value is a rotation event.

## Known secrets
| Name | Used by | Notes |
|---|---|---|
| `HACVSP_FORK_RPC` | Stage 7 fork tests | archive-node RPC URL; treat as credential (embedded API keys) |

It is the only variable the engagement's `.env` holds, and it reaches one
container. `docker/compose.yaml` gives that file to `stage-07` and to no other
service. The variable is not also declared in `environment`, because Compose lets
a pass-through with no value override the file: until 2026-12-15 the container saw
it empty unless the shell had exported it.

The run's tuning (`HACVSP_INV_RUNS`, `HACVSP_INV_DEPTH`, `HACVSP_MUTATION_LIMIT`)
is not a secret and does not come from that file. It comes from the shell that runs
`hacvsp stage`, and the run records it.

Signing holds no key file. A signature is a wallet signature (EIP-712) that the
reviewer makes on a device through `cast` 1.9.0, and the gates verify it against
`review/REVIEWERS.json`. The pipeline has no cryptographic code of its own and
signs nothing.

## Rules
1. Raw values enter via `.env` files or hidden prompts, never as command-line
   arguments (process lists are public), and never as exported shell variables:
   the engagement's `.env` is the one source.
2. When a credential rotates, enumerate every copy (`.env` files across
   engagements, backups) and rotate in one pass; verify it before done.
3. Sweep-then-destroy: never delete key material in the same command that
   recovers values; verify recovery first.
4. The pipeline never commits `.env`; `git status` before any commit of
   engagement evidence is mandatory.
5. When the repository has CI, its secrets are the runner's secrets; the workflows
   name them and never hold a value.
