# waf-assets (Python)

Python port of the Deno/TypeScript scripts in the parent folder, for **Check Point CloudGuard WAF SaaS / Infinity Next**. It has the same behaviour, the same YAML files and the same safety checks, as one command with four subcommands:

| Python | Deno equivalent |
|--------|-----------------|
| `waf-assets deploy [--dry-run] [--no-enforce]` | `deploy-assets-checkpoint-waf-saas.ts` |
| `waf-assets upload [--no-enforce]` | `upload-certificates-checkpoint-wafsaas.ts` |
| `waf-assets apply [--dry-run] [--no-enforce]` | `apply-certificates-checkpoint-wafsaas.ts` |
| `waf-assets enforce [--status] [--force]` | `enforce-checkpoint-wafsaas.ts` |

The YAML schemas (`assets.yaml`, `certificates.yaml`, `apply.yaml`), plan lines, log file names and exit codes are the ones described in the [main README](../README.md). The only differences are listed below.

## Install

Python 3.10 or later. With [uv](https://docs.astral.sh/uv/) (recommended):

```bash
uv tool install ./python        # installs the `waf-assets` command
# or, without installing:
cd python && uv run waf-assets --help
```

With pip:

```bash
python3 -m venv .venv && . .venv/bin/activate
pip install ./python
```

Dependencies: `httpx`, `PyYAML`, `cryptography`. **No `openssl` binary is needed**: PEM and PFX (modern and legacy 3DES/RC2) are read with the `cryptography` library.

## Usage

Run it from the folder that holds the YAML files and the `.env`:

```bash
waf-assets deploy --dry-run
waf-assets deploy

waf-assets upload --no-enforce
waf-assets apply --dry-run
waf-assets apply

waf-assets enforce --status
```

Options shared by every command:

- `--env-file PATH` — credentials file (default `.env`). Variables already exported in the shell win over the file, so `dotenvx run -- waf-assets …` also works.
- `-f/--file PATH` (deploy, upload, apply) — use another YAML file instead of the default one.

Exit codes: `0` OK or nothing to do; `1` some item, conflict or publish/enforce failed; `2` configuration or usage error (nothing was touched).

## Differences from the Deno version

- One command with subcommands instead of four scripts.
- `.env` is read directly (no `dotenvx` required).
- Certificates are parsed with `cryptography` instead of the `openssl` CLI. The checks, warnings and normalisation are the same: the leaf is matched to the key, the chain is rebuilt and reordered, dates and SAN are checked, and the key is converted to PKCS#8.

## Tests

```bash
cd python
uv run pytest
```

The tests run offline: the API is a mock on `httpx.MockTransport`, and the PKI is generated on the fly. They cover the API client (retries, 401, "session is publishing", tasks, publish/enforce, `guarded_mutation`), certificate loading (PEM/PFX, RSA/ECDSA, CRLF, PKCS#1, reversed chain, legacy PFX, error cases), hybrid encryption (decrypted back in the test), `plan_apply`, asset validation and planning, and end-to-end runs of each command.
