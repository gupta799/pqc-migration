# Following a finding with VVAH

Use the optional VVAH 1.6 Context Graph to find which code paths need testing when a cryptographic dependency changes. For example, PyJWT's RS256 registry entry sits in `get_default_algorithms`. VVAH traced incoming calls from the constructors for `PyJWK` and `PyJWS`. This identifies application consumers, while the set of algorithms accepted by a particular deployment still depends on its configuration.

## Run a trace

Use an existing VVAH 1.6 environment or install the reviewed upstream revision with its embedded graph dependencies in a Python 3.11+ virtual environment. Set `SKILL` to the directory containing `SKILL.md` and `REPO` to the target checkout. Supply the relative path and one-based line from the inventory.

~~~sh
python -m pip install 'git+https://github.com/visa/visa-vulnerability-agentic-harness.git@2b4248bd0c91764b0f47ee9dd2f8d985e6ae04e5'
python "$SKILL/scripts/vvah_pqc.py" "$REPO" --file "$FILE" --line "$LINE" --trace
~~~

For structured AWS findings, install the skill's `scripts/requirements-iac.txt` in the same environment.

## How it works

The adapter uses VVAH’s local `Workspace.analyze` extension point to add a `PqcFinding` for each selected inventory row. It links a source finding to the smallest unambiguous enclosing callable, then follows upstream `CALLS` edges to identify its callers. Imported policies, dynamic dispatch and external consumers may have no resolved caller. An infrastructure finding carries the declared resource, property and source line.

The command reports the VVAH version, snapshot fingerprint, coverage and whether results were truncated. The default limit is 500 findings. The temporary graph uses an embedded database and runs without model credentials. [VVAH extension API](https://github.com/visa/visa-vulnerability-agentic-harness/blob/2b4248bd0c91764b0f47ee9dd2f8d985e6ae04e5/vvaharness/context_graph_sdk/docs/plugins.md)
