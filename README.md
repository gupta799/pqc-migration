# PQC Migration

A portable skill for finding where software and AWS infrastructure depend on classical cryptography, and choosing a post-quantum migration you can actually test.

![PQC Migration workflow for Claude Code, Codex, and VVAH, from scanning code and AWS infrastructure to verifying a change](docs/media/flow.svg)

Imagine you own a release pipeline. Terraform tells you the container-signing key is RSA. Before you replace it, you need to know who signs each image, which systems verify it, and whether older releases will still pass verification. The skill starts at the key declaration and follows that dependency to a concrete rollout question. It takes the same approach to TLS listeners and the clients that connect to them.

## What it found

| Public repository | Finding | Migration decision |
| --- | --- | --- |
| GOV.UK infrastructure | Two CI signing keys serve different consumers. Container images use RSA-4096, while mobile configuration uses P-256. [Image key](https://github.com/alphagov/govuk-infrastructure/blob/4a33b3eb3f94d35e8c5f5f3ec6cff1d6a457d10d/terraform/deployments/ecr/signing-key.tf#L4) · [Mobile key](https://github.com/alphagov/govuk-infrastructure/blob/4a33b3eb3f94d35e8c5f5f3ec6cff1d6a457d10d/terraform/deployments/mobile-backend/signing-key.tf#L4) | Test image verifiers and mobile clients separately before rotating either key. |
| widdix AWS templates | Seven HTTPS listener declarations select the same classical ELB policy. In a local copy, changing one Fargate listener to a PQ-capable policy changed only that listener’s policy in the scan. [Listener](https://github.com/widdix/aws-cf-templates/blob/25d193a7bfba38e5e3a79bf980b4fc6de39684ae/fargate/cluster.yaml#L280) | Stage one listener and measure which groups real clients negotiate. The rehearsal covered the template only. |

### 20-project survey

On December 5, 2026, the skill scanned **57,663 source and configuration files** across 20 projects with more than 21,000 GitHub stars each. Caddy and NATS already offer hybrid key exchange by default. Gitea Actions shows a different migration problem. Changing how it signs a job token also requires the services that verify the token to accept the new signature.

<details>
<summary>See one finding and a migration test for each project</summary>

| Project and source | What the scan found | What to test first |
| --- | --- | --- |
| [Ansible](https://github.com/ansible/ansible/blob/439ded179564fd24b76b811545d57002da06a64e/lib/ansible/_internal/_ssh/_ssh_agent.py#L318) | The SSH connection plugin can load an Ed25519 authentication key into `ssh-agent`. | Test the proposed key type across the controller, SSH agent and managed host. |
| [Argo CD](https://github.com/argoproj/argo-cd/blob/d1ca7be5f8490c422cbc7878113d488d918eba04/util/tls/tls.go#L302) | The self-signed TLS certificate generator can create an RSA key. | Identify components that generate certificates and those that mount them. Test client trust for each. |
| [Caddy](https://github.com/caddyserver/caddy/blob/23ef0d17ecbf79da414e48e2918886d4d1356d34/modules/caddytls/values.go#L114) | Its default server groups include hybrid `X25519MLKEM768`, X25519 and P-256. | Record which group older and newer clients negotiate. |
| [containerd](https://github.com/containerd/containerd/blob/14d0cedc9c54f319c07a09fb133f18c86fa57a72/plugins/server/grpc/plugin.go#L196) | The TCP gRPC endpoint verifies client certificates when a server certificate and client CA are configured. | Rehearse certificate rotation on both the daemon and its clients. |
| [curl](https://github.com/curl/curl/blob/fb33362e42407edc50bc7d0c9a03e81499cb1763/lib/vtls/wolfssl.c#L1070-L1086) | The wolfSSL backend’s explicit group setter supports PQ groups when built with `OPENSSL_EXTRA`. | Check the shipped build, then observe its negotiated group against a representative server. |
| [Envoy](https://github.com/envoyproxy/envoy/blob/4bbcc4499686651d71312cd15d47655c01345f05/source/common/tls/server_context_config_impl.cc#L105) | A runtime flag selects between hybrid-capable and classical default groups for downstream TLS. | Check the flag and explicit overrides on the proxy handling client connections. |
| [etcd](https://github.com/etcd-io/etcd/blob/ba12fade988899cbf8e708feb38d23b0954f4587/client/pkg/transport/listener.go#L322) | Optional Auto-TLS generates ECDSA P-521 keys for self-signed certificates. | Test certificate rotation on both peer and client connections. |
| [Git](https://github.com/git/git/blob/566b6997dd4710b625c0882cf10a7443bf52d183/gpg-interface.c#L105) | X.509 signing and verification use an external helper, `gpgsm` by default. | Use the configured helper to verify new signatures and previously signed commits or tags. |
| [Gitea](https://github.com/go-gitea/gitea/blob/ba346f072ada4a89439514cb4d7378960ba95b3a/services/actions/oidc.go#L33) | Actions signs OIDC job tokens with RS256 and advertises that algorithm in issuer discovery. | Test token issuance and acceptance by every service that verifies workflow identity. |
| [Helm](https://github.com/helm/helm/blob/cab109702873e8fe15bcc24f73e28915b4823d2b/pkg/registry/client.go#L363) | The OCI registry client can load a client certificate, private key and custom CA. | Test registry login with the replacement certificate chain and trust bundle. |
| [Istio](https://github.com/istio/istio/blob/2964bec57bf93fbdd8a6957d3089b346dc7a7a83/security/pkg/pki/util/generate_csr.go#L67) | Workload certificate requests generate an RSA key when no EC signature algorithm is set. | Issue and rotate a workload certificate with the mesh CA, then test peer authentication. |
| [NATS](https://github.com/nats-io/nats-server/blob/e3ade0ac2d3652953036f86d24ae422a91aa0d7c/server/ciphersuites.go#L71) | Default TLS preferences include hybrid `X25519MLKEM768` and classical alternatives. | Measure negotiation across client versions before retiring fallback. |
| [NGINX](https://github.com/nginx/nginx/blob/e76b6746c92d8b1167f361977032d123f8f92393/src/event/ngx_event_openssl.c#L1799) | With curve-list support, `auto` keeps OpenSSL’s defaults. An explicit list overrides them. | Check the installed OpenSSL build and negotiate a connection to the listener. |
| [PostgreSQL](https://github.com/postgres/postgres/blob/8d90516d76dc0e0ab570096936f0b7083cf76346/src/backend/libpq/be-secure-openssl.c#L2163) | The server passes `ssl_groups` to OpenSSL to configure key exchange. | Test the deployed OpenSSL build with representative libpq clients. |
| [Prometheus](https://github.com/prometheus/prometheus/blob/683552c05eb17c9838b1bdd7b2cd9adfe31ee9d3/documentation/examples/prometheus-stackit.yml#L23) | The STACKIT service discovery **example** uses RS512 to sign an OAuth JWT assertion. | For deployments using this example, check what the identity provider accepts. |
| [Redis](https://github.com/redis/redis/blob/ff28c55fcc15a84016b2e5571713406d09b8fc01/src/redis-cli.c#L3130) | Supported builds of `redis-cli` accept an explicit `--tls-groups` list. | Connect that CLI to the intended Redis listener and record the negotiated group. |
| [restic](https://github.com/restic/restic/blob/f6b8187e1065245e3fb86c652e5aae0cb7880dde/internal/repository/crypto/crypto.go#L16) | Backup payloads use symmetric AES-256 encryption. | Inventory TLS or SSH on the remote backup connection separately. |
| [Syncthing](https://github.com/syncthing/syncthing/blob/76540b6d21c800b81bfd464459ee464b986a3bf3/lib/tlsutil/tlsutil.go#L127) | New device certificates use Ed25519. Browser-compatible certificates use ECDSA P-256. | Rehearse peer re-pairing when rotating the certificate that determines a device’s ID. |
| [Terraform](https://github.com/hashicorp/terraform/blob/443ebd734f18bd3a2344e66ed6cadc5de184c6a4/internal/lang/funcs/crypto.go#L194) | The `rsadecrypt` expression function reads RSA PKCS#1 v1.5 ciphertext. | Find the producer and test decryption of existing values during a format change. |
| [Traefik](https://github.com/traefik/traefik/blob/43b27758c5ffc5fd92f50652fa1bcb7a4d97cf2b/pkg/tls/tlsmanager.go#L109) | An explicit TLS curve list can exclude Go’s hybrid defaults. Traefik warns about this configuration. | Check which routers use an override and test their clients. |

Each project links to the reviewed source at the scanned commit. The survey covered code and configuration. Deployed settings and live handshakes were outside its scope. Helm’s infrastructure scan could not parse two unrendered Ingress templates in chart-lint test fixtures.

</details>

[![Two AWS repository scans in a terminal](docs/media/aws-iac-preview.gif)](https://raw.githubusercontent.com/gupta799/pqc-migration/main/docs/media/aws-iac.mp4)

[Watch the 13-second demo](https://raw.githubusercontent.com/gupta799/pqc-migration/main/docs/media/aws-iac.mp4)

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

Created by [Jaiydev Gupta](https://github.com/gupta799). [Apache 2.0](LICENSE)
