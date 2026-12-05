# Install PQC Migration

The repository publishes the `pqc-migration` plugin in the `jaiydev-plugins` marketplace. Both hosts use the same [skill](../.agents/skills/migrate-post-quantum/SKILL.md), including its Python scripts and references.

## Claude Code

~~~sh
claude plugin marketplace add gupta799/pqc-migration
claude plugin install pqc-migration@jaiydev-plugins
claude plugin details pqc-migration@jaiydev-plugins
~~~

Start a new Claude Code session in the target repository and invoke `/pqc-migration:migrate-post-quantum`. For example, ask it to inventory the repository and trace the callers of one TLS finding.

## Codex

~~~sh
codex plugin marketplace add gupta799/pqc-migration
codex plugin add pqc-migration@jaiydev-plugins
codex plugin list --marketplace jaiydev-plugins
~~~

Start a new Codex session in the target repository and ask it to use the PQC Migration plugin to inventory the checkout. If your version provides installation through the plugin browser, open `/plugins` after adding the marketplace and choose **PQC Migration**.

## Local execution

The skill runs in a workspace with a checked-out repository and Python. The core inventory requires Python 3.10+. The live TLS checks require a discoverable OpenSSL 3.5+ shared library with hybrid group support and its CLI. VVAH adapters require the [documented graph environment](../.agents/skills/migrate-post-quantum/references/vvah-plugin.md). The inventory and TLS tools pass only executable lookup, temporary-directory, and operating-system settings to their local subprocesses. The TLS probe uses its own OpenSSL configuration. The plugin managers install the skill and its scripts. Set up these runtime dependencies separately.

## Distribution and replay

The marketplace catalogs point to `.agents/`, which doubles as the plugin root and contains the canonical `skills/` tree. Run the following from the repository root to build a standalone archive or verify an installation in disposable host profiles.

~~~sh
python3 tools/build_plugin.py
python3 -m unittest discover -s tests -p test_packaging.py -v
python3 tools/smoke_hosts.py
~~~

The reviewer archive is [pqc-migration-0.2.1.zip](../release/pqc-migration-0.2.1.zip). It contains the plugin manifests, README, license, icon, and complete skill. For authenticated directory review, submit the repository with plugin subdirectory `.agents` in [Anthropic’s plugin directory](https://claude.ai/directory/manage), or upload the archive through [OpenAI’s skills-only plugin submission flow](https://developers.openai.com/plugins/deploy/submission). Each directory manages its own review and listing.
