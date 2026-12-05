# PQC Migration Harness

An independent agent skill by Jaiydev Gupta. Use it to find cryptographic dependencies, migrate an OpenSSL TLS policy, and check the key exchange that clients actually negotiate. The discovery stage can use Visa’s open-source Vulnerability Agentic Harness (VVAH) to identify which application functions depend on a crypto wrapper.

| Stage | Output |
| --- | --- |
| Discover | Local JSON inventory with source locations, rule IDs, and coverage counts. Optional VVAH caller paths link findings inside functions to application entry points. |
| Remediate | Reviewable, idempotent patch to one explicitly selected OpenSSL TLS policy. The migration matrix covers planning for other stacks, signatures, and PKI. |
| Validate | Fresh OpenSSL client/server handshakes with the named profile. JSON verdict based on negotiated group, peer compatibility, protocol floor, and hostname verification. |

## Run it

Requires Python 3.10+. Git is used for repository-aware inventory when present. Runtime checks need the OpenSSL CLI and a system-discoverable OpenSSL 3.5+ libssl with hybrid group support. The runtime checks use OpenSSL's connected memory BIOs, so they need no network listener, external service, model, or API key.

The skill lives at [.agents/skills/migrate-post-quantum/SKILL.md](.agents/skills/migrate-post-quantum/SKILL.md). Place the folder in the corresponding skills directory in your target repository, then ask your agent to use it to inventory the project and migrate one boundary. The scripts can also run directly:

~~~sh
skill=.agents/skills/migrate-post-quantum
python3 "$skill/scripts/inventory.py" /path/to/repo > /tmp/pqc-inventory.json
config=$(mktemp)
cp examples/service.cnf "$config"
python3 "$skill/scripts/hybrid_tls.py" verify "$config" --section service --mode baseline
python3 "$skill/scripts/hybrid_tls.py" plan "$config" --section service --mode strict
python3 "$skill/scripts/hybrid_tls.py" apply "$config" --section service --mode strict
python3 "$skill/scripts/hybrid_tls.py" verify "$config" --section service --mode strict
rm "$config"
python3 -m unittest discover -s tests -v
~~~

Strict policy allows only TLS 1.3 with X25519MLKEM768. Transition policy uses separate OpenSSL group tuples to prefer hybrid even when a compatible peer offers a classical key share first, while still allowing X25519-only peers. A separate negative control demonstrates why a colon-separated group list is not equivalent. These are local test results, not a guarantee for every deployed peer. Coordinate cutoff and rollback with your peers and measure deployed fallback. The editor accepts a deliberately small, standalone OpenSSL SSL configuration subset and rejects includes, variable expansion, custom modules, shared aliases, and unsupported policy instead of guessing.

## Trace a finding with VVAH

Pass the repository-relative file and one-based line from an inventory finding to the optional caller tracer. Run it in a Python environment with the VVAH 1.6 Context Graph SDK and its embedded graph backend. It builds a local snapshot and follows incoming call edges to the functions that depend on the selected wrapper. The graph test uses a payment service with the call chain `submit_payment → open_gateway → configure_transport`.

~~~sh
python3 .agents/skills/migrate-post-quantum/scripts/vvah_callers.py /path/to/repo --file payments.py --line 5
python3 -m unittest discover -s tests -p test_vvah_callers.py -v
~~~

The graph identifies source-level callers. OpenSSL independently measures TLS negotiation. A configuration file or module-level setting can still enter migration review even when it has no enclosing function. The core inventory and handshake tests work without the optional SDK.

## Proof and limits

See [the recorded run](evidence/RESULTS.md) and the machine-readable outputs in [evidence](evidence/). The negative control requires the old policy to **fail** the new gate. The success case keeps hostname and certificate verification enabled. Test certificates use classical RSA. The gate proves local hybrid key establishment with the exact configuration bytes named in the output. It does not prove post-quantum identity, independent vendor interoperability, or production readiness.

Start with the [migration matrix](.agents/skills/migrate-post-quantum/references/migration.md) for vendor/HSM/PKI and payment-network follow-through. The matrix also links to Visa’s migration roadmap and the version of VVAH used here.
