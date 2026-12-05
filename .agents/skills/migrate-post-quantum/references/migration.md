# Migration matrix and evidence contract

## What to inventory

| Static clue | What to establish | Likely migration path |
| --- | --- | --- |
| TLS versions, groups, SSL contexts, gateway policy | Actual terminator, negotiated group, both sides of proxy hops, external clients | TLS 1.3 baseline, then supported hybrid key exchange and explicit fallback |
| RSA encryption, DH/ECDH, public-key wraps, envelope encryption | Whether the public-key step protects long-lived data or stored DEKs | Provider-supported KEM/envelope design and versioned ciphertext, not a drop-in algorithm swap |
| RSA/ECDSA/EdDSA, JOSE, certificates, code signing | Signer/verifier population, CA chains, key rotation and long-lived verification | Protocol-supported ML-DSA/SLH-DSA where appropriate, with versioned formats and verified interoperability |
| Crypto imports, providers, lockfiles, KMS/HSM/PKCS#11 references | Effective runtime provider and hardware/managed feature support | Shared crypto policy, vendor roadmap, lifecycle and module validation as required |
| AES/HMAC/hash | Usage and governing policy | Not an automatic PQ migration target. Evaluate policy separately |
| ML-KEM or hybrid group names | Whether the exact deployed path negotiates or uses it | Runtime proof, not a declaration of compliance |

Use Git-aware source coverage plus build/SBOM, deployment inventory, public-certificate metadata and authorized runtime telemetry. Never copy private keys or secret-bearing lines into the report. The script emits rule IDs and locations, not source excerpts. It is heuristic and local. A missing match does not clear a wrapper, transitive dependency, managed service, binary, secret store, or off-repo configuration. Git scanning includes tracked and non-ignored untracked files, not submodule contents. Non-Git trees use a bounded file walk with known directory exclusions.

Record each confirmed boundary with file:line, component, owner, primitive and role, effective provider/version, terminator, peers, data lifetime/trust horizon, proposed policy, fallback expiry, and links to evidence. Keep unknowns explicit. For mTLS test client and server authentication, issuance, renewal, revocation, and trust stores separately. For payments, validate existing partner connectivity, applicable certification, latency budgets, and availability before rollout. Measure handshake success, p95/p99, CPU, bytes, and classical fallback rates across actual client versions and network paths. Rehearse rollback and define who can invoke it.

## VVAH fit

The discovery step can run VVAH 1.6’s local Context Graph SDK. From a VVAH-enabled Python environment, pass a source finding’s repository-relative file and one-based line number to the adapter:

~~~sh
python3 <skill>/scripts/vvah_callers.py <repo> --file payments.py --line 5 --depth 3
~~~

The adapter builds an embedded graph in a temporary directory, finds the innermost callable whose source range includes the finding, and calls `CodeGraph.impact` on upstream `CALLS` edges. JSON contains the SDK version, snapshot fingerprint, and file/line anchors for callers. Graph lookups use bound query parameters. The skill converts SDK zero-based ranges back to the inventory's one-based numbering. A module-level import returns `no_enclosing_callable`; ambiguous ownership is reported separately. An empty caller list means the analyzed graph resolved no incoming calls within the requested depth. Trace dynamic dispatch, external consumers, and infrastructure boundaries using build/deployment evidence.

Use an existing VVAH 1.6 installation, or install the reviewed upstream revision in an isolated environment on a supported platform:

~~~sh
python3 -m pip install 'git+https://github.com/visa/visa-vulnerability-agentic-harness.git@2b4248bd0c91764b0f47ee9dd2f8d985e6ae04e5'
~~~

The optional integration test uses the actual VVAH SDK, its pinned Tree-sitter packages, and embedded ArcadeDB. From the repository root, run `python3 -m unittest discover -s tests -p test_vvah_callers.py -v` with that environment. Inventory, migration and handshake verification can also run independently of the graph.

## Transition policy

OpenSSL 3.5 group tuples are ordered with a slash. Use X25519MLKEM768/X25519 for a transition that prefers hybrid, including when a mixed peer initially sends only a classical key share. A colon groups the alternatives together and can accept the initial classical share. Both patterns can allow classical-only peers, so verify measured fallback on the actual endpoint. Test the extra round trip and client compatibility before rollout.

## Sources

- [Visa, Securing Payments in the Quantum Era (December 2026), roadmap and validation, pp. 11–12](https://corporate.visa.com/content/dam/VCOM/corporate/visa-perspectives/security-and-trust/documents/securing-payments-in-the-quantum-era.pdf)
- [Visa's December 4 PQC guidance](https://corporate.visa.com/en/sites/visa-perspectives/security-trust/post-quantum-cryptography-payment-security.html)
- [NIST NCCoE PQC migration](https://www.nccoe.nist.gov/applied-cryptography/migration-to-pqc) and [FIPS 203–205 announcement](https://csrc.nist.gov/news/2024/postquantum-cryptography-fips-approved)
- [OpenSSL 3.5 TLS group support and selection](https://docs.openssl.org/3.5/man3/SSL_CTX_set1_curves/)
- [VVAH public source reviewed](https://github.com/visa/visa-vulnerability-agentic-harness/tree/2b4248bd0c91764b0f47ee9dd2f8d985e6ae04e5)

Use the [AWS infrastructure guide](aws.md) for source-to-resource ownership, immutable key migration, and evidence from each managed TLS connection.
