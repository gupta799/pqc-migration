# PQC Migration — recorded validation

Version 0.2.1 passed all **17 tests** with the VVAH runtime present. The release includes tests for the native graph plugin, both packaging formats, child-process environment handling, the source inventory, and TLS negotiation. [Release test log](release-tests.txt) · [Host installation evidence](plugin-hosts.json)

**TLS and inventory suite** — 8 tests passed. The strict and transition policy gates both passed actual libssl TLS handshakes on OpenSSL 3.5.9. The unmodified baseline failed the strict gate as expected.

| Peer | Classical baseline | Strict hybrid | Hybrid transition |
| --- | --- | --- | --- |
| Hybrid only | Rejected | X25519MLKEM768 | X25519MLKEM768 |
| Mixed, hybrid key share first | X25519 | X25519MLKEM768 | X25519MLKEM768 |
| Mixed, classical key share first | X25519 | X25519MLKEM768 | X25519MLKEM768 |
| Classical only | X25519 | Rejected | X25519 |
| TLS 1.2 only | Rejected | Rejected | Rejected |
| Wrong hostname | Rejected by client | Rejected by client | Rejected by client |

The grant of classical fallback was explicitly tested. As a second negative control, collapsing the ordered transition groups into one tuple made OpenSSL select classical X25519 for the mixed peer that sent a classical key share first. The transition gate then failed. The suite also verifies that a TLS 1.2-capable configuration fails the TLS 1.3 floor check.

Raw evidence includes the policy file SHA-256, the runtime library version, negotiated TLS groups, and rejection codes.

- [Classical baseline](baseline.json)
- [Unchanged config fails strict validation](unchanged-strict-negative.json)
- [Strict diff](strict.patch) and [strict result](strict.json)
- [Transition diff](transition.patch) and [transition result](transition.json)
- [Single-tuple regression fails transition gate](same-tuple-negative.json)
- [Unit and integration test log](tests.txt)

## VVAH caller mapping

Two additional integration tests exercised VVAH 1.6.0's Context Graph SDK and embedded ArcadeDB backend. Starting with the inventory's `SSLContext` match on line 5 of a payment fixture, VVAH resolved the call chain `submit_payment → open_gateway → configure_transport`. The module-level import produced `no_enclosing_callable`. The combined run exercised all 10 tests.

[Graph result](vvah-callers.json) · [Combined test run](tests-with-vvah.txt)

The inventory also ran against the public VVAH checkout at commit 2b4248bd0c91764b0f47ee9dd2f8d985e6ae04e5. It scanned 991 of 1,076 Git-listed candidates (85 outside supported file types) and reported 247 heuristic matches. These are neither confirmed vulnerabilities nor a complete cryptographic inventory. No VVAH model, attack, or remediation stages ran.

Replay from the repository root with Bash, Python 3.10+, Git, and OpenSSL 3.5+:

~~~sh
bash tests/reproduce.sh /tmp/pqc-evidence
~~~

**Scope.** Both endpoints use the same libssl build and exchange actual TLS handshake data through connected memory BIOs. The server loads the exact named OpenSSL policy and authenticates with an ephemeral RSA-2048 certificate. These results establish local key exchange and fallback behavior. They do not validate post-quantum certificates, production networking, payment-partner interoperability, performance, or compliance.
