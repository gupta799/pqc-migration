# PQC Migration

Find where a codebase relies on classical public-key cryptography, trace which callers depend on it, and validate a migration with real TLS handshakes. PQC Migration packages one skill for Claude Code and Codex, plus a native VVAH Context Graph plugin. Created by Jaiydev Gupta.

![How PQC Migration works in Claude Code, Codex, and VVAH](docs/media/flow.svg)

## Watch it run

[![Terminal recording of the PyJWT inventory, VVAH caller trace, and hybrid TLS check](docs/media/pqc-migration-preview.gif)](https://raw.githubusercontent.com/gupta799/pqc-migration/main/docs/media/pqc-migration.mp4)

[Watch the 21-second MP4](https://raw.githubusercontent.com/gupta799/pqc-migration/main/docs/media/pqc-migration.mp4) · [Raw terminal replay](docs/media/pqc-migration.cast) · [Run the same commands](evidence/pyjwt/README.md#replay)

## What it found

In **PyJWT 2.10.1**, the inventory picked up the registry entries for **RS256, ES256, and EdDSA**. For the RS256 entry at `jwt/algorithms.py:119`, VVAH attached the source finding to `get_default_algorithms` and traced it to the constructors for both `PyJWK` and `PyJWS`. Those paths identify consumers to test if the registry changes. To determine which algorithms a deployment accepts, check its issuer and verifier configuration. [Pinned source and findings](evidence/pyjwt/) · [VVAH graph output](evidence/pyjwt/vvah.json)

The video then switches to a small OpenSSL service configuration. A mixed peer negotiated classical X25519 with the original policy and **X25519MLKEM768** after the change. The strict policy rejected a classical-only client. A separate transition-policy test found that putting both groups in the same OpenSSL preference tuple could still select a classical first key share from a hybrid-capable client. [Before and after](evidence/RESULTS.md) · [Regression evidence](evidence/same-tuple-negative.json)

## Install and run

**Claude Code**

~~~sh
claude plugin marketplace add gupta799/pqc-migration
claude plugin install pqc-migration@jaiydev-plugins
~~~

**Codex**

~~~sh
codex plugin marketplace add gupta799/pqc-migration
codex plugin add pqc-migration@jaiydev-plugins
~~~

Try asking *“Use PQC Migration on this repository. Show me where signatures and key exchange are configured, trace one finding to its callers, and identify the smallest change we can validate.”* [Plugin installation guide](docs/plugins.md) · [Agent skill](.agents/skills/migrate-post-quantum/SKILL.md)

**VVAH 1.6** — from this checkout, using Python with VVAH’s graph dependencies:

~~~sh
python3 .agents/skills/migrate-post-quantum/scripts/vvah_pqc.py /path/to/project
python3 .agents/skills/migrate-post-quantum/scripts/vvah_pqc.py /path/to/pyjwt --file jwt/algorithms.py --line 119 --trace
~~~

The plugin registers with VVAH’s local graph SDK, writes a finding node for each selected candidate, and attaches it to its enclosing function when VVAH can resolve one. The trace follows call edges through that graph. [VVAH integration and setup](.agents/skills/migrate-post-quantum/references/vvah-plugin.md)

## Migration coverage

| Component | What you get |
| --- | --- |
| Source and configuration inventory | Local candidates for classical signatures, public-key encryption, key exchange, PKI, hybrid groups, providers, and managed crypto. Each has a path, line when available, and rule ID. Coverage counts show skipped files. |
| OpenSSL 3.5+ TLS policy | A reviewable diff for one named profile. Apply a strict hybrid-only policy or a transition policy with explicit classical fallback. |
| Runtime validation | Real client/server handshakes for hybrid-only, mixed, and classical-only peers. The suite also checks the TLS version floor and rejects a wrong hostname. |
| Other protocols, PKI, HSMs, and vendors | An inventory and migration plan covering trust relationships, compatibility, key rotation, evidence, and rollback. |

The OpenSSL tests use an ephemeral RSA certificate, so the observed post-quantum property is **hybrid key establishment**. Product interoperability, post-quantum certificate authentication, and production behavior require their own integration tests. [Migration matrix and Visa guidance](.agents/skills/migrate-post-quantum/references/migration.md)

## Reproduce the evidence

~~~sh
python3 -m unittest discover -s tests -v
bash tests/reproduce.sh /tmp/pqc-evidence
~~~

The base inventory requires Python 3.10+. TLS tests require the OpenSSL CLI and a discoverable OpenSSL 3.5+ shared library. Use Python 3.11+ with VVAH 1.6 and its graph dependencies to run the native graph tests. [Full release test log](evidence/release-tests.txt) · [Plugin installation checks](evidence/plugin-hosts.json) · [Apache 2.0 license](LICENSE)
