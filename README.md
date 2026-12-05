# PQC Migration

A portable skill for finding where software and AWS infrastructure depend on classical cryptography, and choosing a post-quantum migration you can actually test.

Imagine you own a release pipeline. Terraform tells you the container-signing key is RSA. Before you replace it, you need to know who signs each image, which systems verify it, and whether older releases will still pass verification. The skill starts at the key declaration and follows that dependency to a concrete rollout question. It takes the same approach to TLS listeners and the clients that connect to them.

## What it found

| Public repository | Finding | Migration decision |
| --- | --- | --- |
| GOV.UK infrastructure | Two CI signing keys serve different consumers. Container images use RSA-4096, while mobile configuration uses P-256. [Image key](https://github.com/alphagov/govuk-infrastructure/blob/4a33b3eb3f94d35e8c5f5f3ec6cff1d6a457d10d/terraform/deployments/ecr/signing-key.tf#L4) · [Mobile key](https://github.com/alphagov/govuk-infrastructure/blob/4a33b3eb3f94d35e8c5f5f3ec6cff1d6a457d10d/terraform/deployments/mobile-backend/signing-key.tf#L4) | Test image verifiers and mobile clients separately before rotating either key. |
| widdix AWS templates | Seven HTTPS listener declarations select the same classical ELB policy. In a local copy, changing one Fargate listener to a PQ-capable policy changed only that listener’s policy in the scan. [Listener](https://github.com/widdix/aws-cf-templates/blob/25d193a7bfba38e5e3a79bf980b4fc6de39684ae/fargate/cluster.yaml#L280) | Stage one listener and measure which groups real clients negotiate. The rehearsal covered the template only. |

[![Two AWS repository scans in a terminal](docs/media/aws-iac-preview.gif)](https://raw.githubusercontent.com/gupta799/pqc-migration/main/docs/media/aws-iac.mp4)

[Watch the 13-second demo](https://raw.githubusercontent.com/gupta799/pqc-migration/main/docs/media/aws-iac.mp4) · [View the animated workflow](docs/media/flow.svg)

## Use the skill

Install one checkout for **Codex** and **Claude Code**:

~~~sh
mkdir -p ~/.agents/skills ~/.claude/skills
git clone https://github.com/gupta799/pqc-migration.git ~/.agents/skills/migrate-post-quantum
ln -s ~/.agents/skills/migrate-post-quantum ~/.claude/skills/migrate-post-quantum
~~~

Open your target repository. Invoke `$migrate-post-quantum` in Codex or `/migrate-post-quantum` in Claude Code. Try this:

> Find the signing keys and TLS endpoints in this repo. Pick one change, identify who depends on it, and tell me how we could verify it.

Other agents can read [SKILL.md](SKILL.md). For a direct AWS scan, use Python 3.10+ in a virtual environment:

~~~sh
skill=~/.agents/skills/migrate-post-quantum
python -m pip install -r "$skill/scripts/requirements-iac.txt"
python "$skill/scripts/inventory.py" /path/to/repo --require-aws-iac
~~~

## Where VVAH fits

The skill runs on its own. When VVAH is available, it adds a local code graph. In PyJWT, VVAH linked an RS256 registry entry to its enclosing function and followed incoming calls to the `PyJWK` and `PyJWS` constructors. Those are two concrete places to test a signing change. In CloudFormation, it records the listener’s resource name, property and source line. [VVAH instructions](references/vvah.md) · [PyJWT registry](https://github.com/jpadilla/pyjwt/blob/3ebbb22f30f2b1b41727b269a08b427e9a85d6bb/jwt/algorithms.py#L119)

Created by [Jaiydev Gupta](https://github.com/gupta799). [Apache 2.0](LICENSE)
