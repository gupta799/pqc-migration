# PQC Migration

Find where an application or its infrastructure depends on classical public-key cryptography. Trace who signs, who verifies, and where TLS terminates. Change one boundary at a time and record what the evidence establishes. Created by Jaiydev Gupta.

![PQC Migration workflow for source, infrastructure, caller tracing, and TLS validation](docs/media/flow.svg)

## Findings from two public repositories

| Repository | What the configuration declares | What to test before changing it |
| --- | --- | --- |
| [GOV.UK infrastructure](https://github.com/alphagov/govuk-infrastructure/tree/4a33b3eb3f94d35e8c5f5f3ec6cff1d6a457d10d) | The container-image signing key uses RSA-4096. The mobile backend signing key uses P-256. Each key has a corresponding GitHub Actions role with signing permissions. | Identify the consumers that verify each artifact. Test a second key and signature format, including verification of artifacts signed with the old key. |
| [widdix AWS CloudFormation templates](https://github.com/widdix/aws-cf-templates/tree/25d193a7bfba38e5e3a79bf980b4fc6de39684ae) | Seven listener declarations select the same classical ELB policy. The Fargate cluster's HTTPS listener is conditional on supplying a certificate. Its separate KMS template accepts several algorithms through a parameter. | Test one listener policy change with representative clients. Get the stack parameter value before assigning a KMS migration. |

These are findings about the pinned source snapshots. The evidence includes file and line references, scan coverage, and a reproducible before-and-after change to one Fargate listener template. [Scan reports and replay](evidence/aws-iac/)

## Watch the scan

[![Terminal recording of PQC Migration scanning GOV.UK Terraform and widdix CloudFormation](docs/media/aws-iac-preview.gif)](https://raw.githubusercontent.com/gupta799/pqc-migration/main/docs/media/aws-iac.mp4)

[Watch the MP4](https://raw.githubusercontent.com/gupta799/pqc-migration/main/docs/media/aws-iac.mp4) · [Terminal replay](docs/media/aws-iac.cast) · [Run the demo commands](tests/demo/aws.sh)

## Run on your repository

From a checkout of this project with Python 3.10+:

~~~sh
python3 -m venv .venv
. .venv/bin/activate
skill=.agents/skills/migrate-post-quantum
python -m pip install -r "$skill/scripts/requirements-iac.txt"
python "$skill/scripts/inventory.py" /path/to/project --require-aws-iac > /tmp/pqc-inventory.json
~~~

The AWS pass covers KMS keys, ELBv2 listeners, CloudFront viewer policies, S3 KMS key references, and supported AWS ALB Ingress manifests on Kubernetes. Open the report's AWS findings alongside the source. For a KMS key, look for its usage, algorithm and verifiers. For a TLS listener, identify both the client-facing policy and the next hop. Resolve parameterized settings from the appropriate stack parameters or rendered configuration. If you only need the original source-code inventory, the Python standard library is sufficient.

In **Claude Code or Codex**, point the agent to the [migration skill](.agents/skills/migrate-post-quantum/SKILL.md) and the target checkout. Try *“Inventory the signing keys and TLS termination points in this repository. Which team controls each, which clients depend on them, and what evidence would let us change one?”*

With **VVAH 1.6** and its graph dependencies installed, trace a source finding to the code that depends on it:

~~~sh
python "$skill/scripts/vvah_pqc.py" /path/to/project --file relative/path.py --line 42 --trace
~~~

Use an actual path and line from the inventory. For infrastructure findings, use the resource address to locate the owner and obtain deployment evidence. [VVAH setup and graph output](.agents/skills/migrate-post-quantum/references/migration.md#vvah-fit)

## Validate a migration

| Boundary | Evidence |
| --- | --- |
| AWS infrastructure | The scanner identifies declared configuration and unresolved settings. A local rescan can establish which resource declaration changed. To confirm a rollout, capture the effective cloud configuration and a handshake or signature verification from the relevant client. [AWS migration guide](.agents/skills/migrate-post-quantum/references/aws.md) |
| Repository-owned OpenSSL policy | Generate a diff for one TLS profile. Verify authenticated hybrid connections, mixed peers, classical fallback or rejection, TLS version enforcement, and hostname checks. The fixture uses an RSA certificate, so the post-quantum property demonstrated is key establishment. [Handshake evidence](evidence/RESULTS.md) |
| Application code | Use VVAH to identify callers that need compatibility tests. The earlier PyJWT case traces a signature registry to two constructors. [Trace and original recording](evidence/pyjwt/) |

~~~sh
python -m unittest discover -s tests -v
bash tests/reproduce.sh /tmp/pqc-tls-evidence
~~~

[All 37 tests passed](evidence/aws-iac/tests.txt) with the AWS parsers, OpenSSL and VVAH available. The TLS checks require the OpenSSL CLI and a discoverable OpenSSL 3.5+ shared library. The optional VVAH tests require its Python environment. [Migration guidance and sources](.agents/skills/migrate-post-quantum/references/migration.md) · [Apache 2.0 license](LICENSE)
