# PyJWT source inventory and VVAH caller trace

PQC Migration scanned a clean checkout of PyJWT 2.10.1. Three entries in its default algorithm registry illustrate the work required to migrate JOSE signatures. The source contains registrations for RS256 (RSA PKCS#1 v1.5 with SHA-256), ES256 (ECDSA P-256 with SHA-256), and EdDSA. These entries document signing and verification capabilities. To prioritize a deployment, establish which algorithm its issuer selects, which verifiers accept it, and how long signatures must remain verifiable. [Pinned upstream source, lines 105–135](https://github.com/jpadilla/pyjwt/blob/3ebbb22f30f2b1b41727b269a08b427e9a85d6bb/jwt/algorithms.py#L105-L135)

| Measurement | Observed |
| --- | --- |
| Repository identity | `jpadilla/pyjwt`, commit `3ebbb22f30f2b1b41727b269a08b427e9a85d6bb` |
| Git-listed paths | 90 |
| Source and configuration files read | 58 |
| Key or certificate paths recorded by metadata only | 7 |
| Paths outside supported file types | 25 |
| Static candidate rows across the checkout | 429, including tests, repeat matches and symmetric/hash references |
| Selected native plugin run | `jwt/algorithms.py:119`, 2 rule matches on the same source line |
| VVAH 1.6.0 graph | 698 nodes, 3,784 edges |
| Owning callable | `get_default_algorithms`, starting on line 105 |
| Resolved callers | `PyJWK.__init__` on line 19, `PyJWS.__init__` on line 32, and one test caller |

The graph associates the source line with its enclosing registry function. The caller paths show where the registry is initialized. Reading one of these paths does not establish that a token was actually signed with RS256. [Inventory JSON](inventory.json) · [Native VVAH plugin JSON](vvah.json)

## Replay

Use Git, Bash, jq, and a Python environment with VVAH 1.6 and its graph dependencies. The final step also uses the OpenSSL CLI and OpenSSL 3.5+ shared library. From the PQC Migration repository root, run the following in Bash.

~~~bash
demo_work=$(mktemp -d)
git clone --quiet --depth 1 --branch 2.10.1 \
  https://github.com/jpadilla/pyjwt.git "$demo_work/pyjwt"
export PQC_DEMO_REPO="$demo_work/pyjwt"
export PQC_DEMO_OUTPUT="$demo_work/results"
mkdir "$PQC_DEMO_OUTPUT"
# Optionally set PQC_DEMO_PYTHON to the Python interpreter with VVAH installed.
demo() { bash tests/demo/pyjwt.sh "$@"; }

demo source
demo inventory
demo trace
demo tls
~~~

The helper checks the SHA and clean working tree before each stage. Inventory and graph JSON retain all candidates and all returned caller paths for their respective scopes. The terminal displays selected fields from those files. For TLS, the helper copies the project's sample OpenSSL configuration into the output directory, applies the strict policy there, and performs real in-memory TLS handshakes. PyJWT itself stays untouched.

[Terminal recording (MP4)](../../docs/media/pqc-migration.mp4) · [Raw terminal timing and output (asciicast v2)](../../docs/media/pqc-migration.cast) · [Replay helper](../../tests/demo/pyjwt.sh)
