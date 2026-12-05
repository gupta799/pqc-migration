# AWS inventory and migration rehearsal

The scanner ran against two complete, clean Git checkouts. Its structured AWS pass looked for supported resource types, parsed candidate files and emitted resource, property and line evidence. It read local source without AWS credentials.

| Pinned checkout | Tracked paths | Text files scanned | AWS candidate files parsed | Structured AWS rows |
| --- | ---: | ---: | ---: | ---: |
| [alphagov/govuk-infrastructure](https://github.com/alphagov/govuk-infrastructure/tree/4a33b3eb3f94d35e8c5f5f3ec6cff1d6a457d10d) | 979 | 786 | 21 | 17 |
| [widdix/aws-cf-templates](https://github.com/widdix/aws-cf-templates/tree/25d193a7bfba38e5e3a79bf980b4fc6de39684ae) | 197 | 130 | 19 | 24 |

All 37 regression tests passed with the AWS parsers, OpenSSL and VVAH available. A second run in a fresh virtual environment reproduced both JSON reports, the source diff and the rehearsal result byte-for-byte. [Test log](tests.txt)

Both strict scans finished with zero parser gaps among recognized candidate files. The JSON reports preserve every structured AWS row, the total inventory row count, and all skip counters. GOV.UK had 30 skipped symlinks and one certificate/key path inventoried by filename. Each count describes the selected revision and coverage rules. [GOV.UK JSON](govuk-infrastructure.json) · [widdix JSON](aws-cf-templates.json)

## GOV.UK release signing and internal TLS

- The ECR key specifies `RSA_4096` and `SIGN_VERIFY`. Manual source review connected it to a GitHub Actions IAM policy granting signing and public-key access. A migration pilot needs the image signer, signature format and downstream image verifiers. [Key declaration](https://github.com/alphagov/govuk-infrastructure/blob/4a33b3eb3f94d35e8c5f5f3ec6cff1d6a457d10d/terraform/deployments/ecr/signing-key.tf#L4) · [CI role permissions](https://github.com/alphagov/govuk-infrastructure/blob/4a33b3eb3f94d35e8c5f5f3ec6cff1d6a457d10d/terraform/deployments/ecr/gha-iam-role.tf#L9)
- The mobile backend declares a distinct `ECC_NIST_P256` signing key. Its role has permission to sign configurations. Identify supported mobile clients and the lifetime of signed configurations before designing dual verification. [Key declaration](https://github.com/alphagov/govuk-infrastructure/blob/4a33b3eb3f94d35e8c5f5f3ec6cff1d6a457d10d/terraform/deployments/mobile-backend/signing-key.tf#L4) · [Signing permissions](https://github.com/alphagov/govuk-infrastructure/blob/4a33b3eb3f94d35e8c5f5f3ec6cff1d6a457d10d/terraform/deployments/mobile-backend/gha-iam-role.tf#L33)
- The internal Network Load Balancer for the Amazon MQ admin UI declares `ELBSecurityPolicy-TLS-1-2-2017-01` on its TLS listener. The target group separately specifies TLS. This gives the infrastructure owner two connections to verify. [Internal NLB and listener](https://github.com/alphagov/govuk-infrastructure/blob/4a33b3eb3f94d35e8c5f5f3ec6cff1d6a457d10d/terraform/deployments/govuk-publishing-infrastructure/amazonmq.tf#L86)

## widdix managed TLS and an unresolved KMS choice

- Seven listener declarations in reusable templates select `ELBSecurityPolicy-FS-1-2-Res-2019-08`. One is the Fargate cluster's conditional HTTPS listener on port 443. The VVAH graph run selected that finding and attached its resource name, property and line with `infrastructure_resource` ownership. [Listener source](https://github.com/widdix/aws-cf-templates/blob/25d193a7bfba38e5e3a79bf980b4fc6de39684ae/fargate/cluster.yaml#L265) · [VVAH result](vvah.json)
- The KMS template permits RSA and ECC in a parameter and defaults to `SYMMETRIC_DEFAULT`. Its resource uses `!Ref KeySpec`, so the scanner returns `unresolved`. Obtaining the selected parameter is the next step for an actual stack. [Parameter choices](https://github.com/widdix/aws-cf-templates/blob/25d193a7bfba38e5e3a79bf980b4fc6de39684ae/security/kms-key.yaml#L66) · [Key resource](https://github.com/widdix/aws-cf-templates/blob/25d193a7bfba38e5e3a79bf980b4fc6de39684ae/security/kms-key.yaml#L102)
- Three CloudFront distributions declare the viewer security policy `TLSv1.2_2025`. The scanner records the configured viewer policy. Observing a particular key exchange requires connection evidence. [Static site distribution](https://github.com/widdix/aws-cf-templates/blob/25d193a7bfba38e5e3a79bf980b4fc6de39684ae/static-website/static-website.yaml#L278)

## One-listener rehearsal

In a temporary copy of `fargate/cluster.yaml`, the replay changes one property on `HttpsListener` to `ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09`. It asserts that the same resource and property now classify as PQ-capable and all other AWS inventory rows for the template match the original. This policy permits classical fallback. Next, a deployment owner would need to check compatibility, stage the change, and measure the negotiated group on actual connections. The recorded deployment verdict is `NOT_VALIDATED`. [One-line diff](listener.patch) · [Before-and-after evidence](listener-rehearsal.json) · [AWS policy groups](https://docs.aws.amazon.com/elasticloadbalancing/latest/application/describe-ssl-policies.html)

## Replay from a fresh checkout

Run these commands from the PQC Migration repository with Git and Python 3.10+.

~~~sh
sources=$(mktemp -d)
git clone https://github.com/alphagov/govuk-infrastructure.git "$sources/govuk-infrastructure"
git -C "$sources/govuk-infrastructure" checkout --detach 4a33b3eb3f94d35e8c5f5f3ec6cff1d6a457d10d
git clone https://github.com/widdix/aws-cf-templates.git "$sources/aws-cf-templates"
git -C "$sources/aws-cf-templates" checkout --detach 25d193a7bfba38e5e3a79bf980b4fc6de39684ae
python3 -m venv "$sources/venv"
. "$sources/venv/bin/activate"
python -m pip install -r .agents/skills/migrate-post-quantum/scripts/requirements-iac.txt
python tests/demo/replay_aws_evidence.py "$sources" "$sources/evidence"
~~~

For the short terminal demo, run `bash tests/demo/aws.sh govuk "$sources"` and `bash tests/demo/aws.sh widdix "$sources"` with jq installed. To reproduce the graph result, install the [VVAH graph dependencies](../../.agents/skills/migrate-post-quantum/references/vvah-plugin.md) and run:

~~~sh
python .agents/skills/migrate-post-quantum/scripts/vvah_pqc.py "$sources/aws-cf-templates" --file fargate/cluster.yaml --line 280
~~~
