---
name: migrate-post-quantum
description: Find quantum-sensitive cryptography in source and AWS infrastructure, trace affected consumers, and validate one migration. Use for PQC readiness, hybrid TLS, signing keys, certificates, Terraform, CloudFormation, and Kubernetes ALB ingress.
---

# PQC Migration

Help the team choose one cryptographic dependency it can actually migrate. Run the commands below using the directory containing this file as `SKILL` and the target checkout as `REPO`.

## Find the boundary

Run `python3 "$SKILL/scripts/inventory.py" "$REPO"` with the output saved outside the target checkout. For AWS infrastructure, install `"$SKILL/scripts/requirements-iac.txt"` in a virtual environment and add `--require-aws-iac`. Check scan coverage and parser gaps. Resolve declared values, references and provider defaults separately.

For each material finding, identify the component owner, the cryptographic operation and the peers that rely on it. For a signing key, find the producer, artifact format and verifiers. For a TLS listener, trace both the client-facing connection and the next hop. Prioritize long-lived confidential data and signatures that must remain verifiable. [AWS guide](references/aws.md) · [Migration guide](references/migration.md)

When VVAH 1.6 is available, trace an application finding to its callers with `python3 "$SKILL/scripts/vvah_pqc.py" "$REPO" --file <relative-path> --line <number> --trace`. Use infrastructure resource identifiers to find the owning configuration. Claude Code and Codex can run the inventory and TLS workflow with the same local scripts. [VVAH integration](references/vvah.md)

## Rehearse one change

For a repository-owned OpenSSL 3.5+ profile with explicit `MinProtocol` and `Groups`, run:

~~~sh
python3 "$SKILL/scripts/hybrid_tls.py" plan "$CONFIG" --section "$PROFILE" --mode strict
~~~

Inspect the diff and confirm the application loads that profile. Use `apply` when the user has requested edits. Strict mode requires X25519MLKEM768. Use transition mode when the owner has approved classical fallback, monitoring and a retirement date.

For an AWS listener, compare the service's documented policies and peer support, change one declaration and rescan. For KMS, use a second key when the spec changes. Verify that consumers can process the new format and still verify or decrypt historical material.

## Report the result

For the edited OpenSSL profile run `python3 "$SKILL/scripts/hybrid_tls.py" verify "$CONFIG" --section "$PROFILE" --mode strict`, matching the selected mode. The local gate checks hybrid, mixed and classical peers, hostname validation and the TLS version floor.

Summarize the finding with its source location, the affected consumers, the change rehearsed and the next test. Distinguish what the source declares, what the local run verified and what remains unknown in the deployment. A managed listener needs real connection observations. A signature change needs a representative artifact verifier.
