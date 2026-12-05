---
name: migrate-post-quantum
description: Inventory cryptographic dependencies in application code and AWS infrastructure as code, prioritize quantum exposure, plan post-quantum cryptography (PQC) migration, and validate one boundary. Use for AWS KMS signing keys, ELB listener TLS policies, CloudFront, Kubernetes ALB ingress, Terraform, CloudFormation, hybrid TLS, PKI, HSMs, or payment integrations.
---

# PQC Migration

## Discover dependencies

Run `python3 <skill>/scripts/inventory.py <repo> > /tmp/pqc-inventory.json` with the output outside the target tree. For AWS infrastructure, install `<skill>/scripts/requirements-iac.txt` in a virtual environment first. Add `--require-aws-iac` for scans where structured AWS coverage is required. Read the coverage and any parser diagnostics before interpreting a clean result.

- **Application code.** Choose a finding with a file and line. With VVAH 1.6 installed, run `python3 <skill>/scripts/vvah_pqc.py <repo> --file <path> --line <line> --trace`. Use enclosing symbols and upstream callers to select integration tests. Check truncation and dynamic or external consumers. [VVAH setup](references/vvah-plugin.md)
- **Infrastructure.** Follow key usage and signing permissions to the artifact verifier. For TLS, map the client, terminator, next hop and certificate on each leg. Treat references, omitted controls, and conditional resources as questions about effective deployment. Check off-repository infrastructure and vendor ownership. [AWS evidence and migration steps](references/aws.md)
- **Prioritization.** Record the owner, peers, data confidentiality lifetime or signature verification horizon, provider and version, compatibility constraints, rollout time, and evidence needed. Assign the first pilot to a boundary whose owner can test both the new configuration and rollback. [Migration matrix](references/migration.md)

## Change one boundary

For a repository-owned OpenSSL 3.5+ policy with explicit `MinProtocol` and `Groups`, generate a reviewable diff with `python3 <skill>/scripts/hybrid_tls.py plan <config> --section <section> --mode strict`. Confirm the exact profile controls the intended terminator. Use `apply` when an edit was requested. Strict accepts only X25519MLKEM768. Use transition mode for a deliberately supported, observable classical fallback with an owner and expiry.

For AWS, validate service, region, provider version, supported client algorithms and rollback. For ELB, select a documented policy for that specific listener type. For KMS, stage a new key and versioned verification path when changing the key spec. Verify existing signatures or ciphertext through retirement. Render and review the IaC change before considering a deployment.

## Verify and report

Run `python3 <skill>/scripts/hybrid_tls.py verify <config> --section <section> --mode strict` (or `transition`). The independent local handshake gate checks hybrid-only, mixed and classical-only peers, TLS 1.2 rejection, and wrong-hostname rejection against the named profile. Label passing results LOCAL POLICY VALIDATED. Check certificate authentication separately.

For infrastructure, rescan the edited template, identify exactly which resource properties changed, and mark this as static evidence. Record authorized staging observations from the real terminator, client or artifact verifier before claiming deployment validation. Mark missing peer tests, cloud configuration, performance or rollback evidence explicitly. Never infer a negotiated group from a TLS version, assume a KMS reference names an asymmetric key, or clear a deployment based on zero static matches.
