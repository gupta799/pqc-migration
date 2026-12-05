# PQC Migration

Find cryptographic dependencies in a local repository, use VVAH to identify which entry points depend on them, and verify a proposed TLS change with real OpenSSL handshakes.

Invoke the `migrate-post-quantum` skill and give it the path to the repository you want to inspect. Python 3.10+ is sufficient for the core inventory. The handshake checks use OpenSSL 3.5+ and its shared library. The optional VVAH adapter uses a Python environment with VVAH 1.6 and its graph dependencies.

[Installation and examples](https://github.com/gupta799/pqc-migration) · [Source and support](https://github.com/gupta799/pqc-migration/issues)

Install from the project marketplace in Claude Code:

~~~text
/plugin install pqc-migration --marketplace gupta799/pqc-migration
~~~
