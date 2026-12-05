# Choosing a migration

| Source clue | What to establish | First experiment |
| --- | --- | --- |
| TLS version, group or listener policy | Which endpoint terminates each connection and which clients connect | Stage one supported hybrid policy, record the negotiated group and measure classical fallback. |
| RSA encryption, DH or ECDH | How long the data must stay confidential and who can decrypt historical records | Test a provider-supported, versioned encryption or key-wrapping workflow with old and new records. |
| Signing keys, JOSE, certificates or code signing | Who signs, who verifies and how long signatures remain valid | Introduce a versioned second key, verify representative artifacts and rehearse return to the prior signer. |
| KMS, PKCS#11, HSM or vendor SDK | Which provider and module are active, which features exist in the target environment and who owns rollout | Confirm service support and test one consuming operation with the owner. |
| AES, HMAC or a hash | Its purpose and the policy governing it | Identify any separate public-key step, such as wrapping a data key or signing a manifest. |

The inventory reads tracked and non-ignored untracked files in Git, with a directory walk for other local trees. Inspect skipped files, external modules, managed settings and off-repository consumers when planning a deployment. Keep private keys and secret-bearing excerpts out of reports.

For payments or mTLS, check both sides of authentication, issuance, renewal, revocation, and partner interoperability. Compare handshake success, tail latency, CPU and fallback rates across representative peers before rollout.

## OpenSSL transition behavior

In OpenSSL 3.5, `X25519MLKEM768/X25519` places hybrid key exchange in a higher-preference group tuple. `X25519MLKEM768:X25519` places the groups in the same tuple and can accept an initial classical share from a hybrid-capable client. Verify the actual selection against both kinds of peer and measure the cost of a retry. A handshake that negotiates hybrid key establishment can still use a classical certificate.

## Sources

- [Visa's payment migration roadmap](https://corporate.visa.com/content/dam/VCOM/corporate/visa-perspectives/security-and-trust/documents/securing-payments-in-the-quantum-era.pdf)
- [NIST migration guidance](https://www.nccoe.nist.gov/applied-cryptography/migration-to-pqc) · [FIPS 203–205](https://csrc.nist.gov/news/2024/postquantum-cryptography-fips-approved)
- [OpenSSL 3.5 group selection](https://docs.openssl.org/3.5/man3/SSL_CTX_set1_curves/)
