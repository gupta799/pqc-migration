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

S0's deterministic seed and S11's load-bearing validation gates inspire this design. It does not invoke VVAH's vulnerability or agent stages. If the upstream SDK is already available and approved, use its public `Workspace` and `CodeGraph.impact` API on a local checkout, following that version's docs. Trace upstream CALLS/IMPORTS into custom crypto wrappers and downstream DEPENDS_ON/USES from each caller; record symbol, path, and graph version. The SDK uses zero-based symbol lines, while inventory lines start at one. Confirm paths against code and deployed config. Graph enrichment is optional and is not a runtime gate. No SDK dependency, model calls, or provider uploads are needed for the scripts.

## Transition policy

OpenSSL 3.5 group tuples are ordered with a slash. Use X25519MLKEM768/X25519 for a transition that prefers hybrid, including when a mixed peer initially sends only a classical key share. A colon groups the alternatives together and can accept the initial classical share. Both patterns can allow classical-only peers, so verify measured fallback on the actual endpoint. Test the extra round trip and client compatibility before rollout.

## Sources

- [Visa, Securing Payments in the Quantum Era (December 2026), roadmap and validation, pp. 11–12](https://corporate.visa.com/content/dam/VCOM/corporate/visa-perspectives/security-and-trust/documents/securing-payments-in-the-quantum-era.pdf)
- [Visa's December 4 PQC guidance](https://corporate.visa.com/en/sites/visa-perspectives/security-trust/post-quantum-cryptography-payment-security.html)
- [NIST NCCoE PQC migration](https://www.nccoe.nist.gov/applied-cryptography/migration-to-pqc) and [FIPS 203–205 announcement](https://csrc.nist.gov/news/2024/postquantum-cryptography-fips-approved)
- [OpenSSL 3.5 TLS group support and selection](https://docs.openssl.org/3.5/man3/SSL_CTX_set1_curves/)
- [VVAH public source reviewed](https://github.com/visa/visa-vulnerability-agentic-harness/tree/2b4248bd0c91764b0f47ee9dd2f8d985e6ae04e5)
