# VVAH graph plugin

The PQC Migration plugin publishes inventory candidates into a VVAH 1.6 local Context Graph. Its `GraphEnricher` registers through `Workspace.analyze(..., plugins=(enricher,))` and runs after VVAH derives graph communities. VVAH stamps every finding with the plugin's name and version and validates the mutation before publishing the snapshot.

## Run

Use Python 3.11+ with VVAH and its embedded ArcadeDB and Tree-sitter dependencies installed. For the tested revision:

~~~sh
python3 -m venv .venv-pqc
. .venv-pqc/bin/activate
python -m pip install 'git+https://github.com/visa/visa-vulnerability-agentic-harness.git@2b4248bd0c91764b0f47ee9dd2f8d985e6ae04e5'
python path/to/skill/scripts/vvah_pqc.py /path/to/project > /tmp/pqc-graph.json
python path/to/skill/scripts/vvah_pqc.py /path/to/project --file payments.py --line 5 --trace
~~~

The command emits the number of repository-wide inventory matches, selected matches, published findings, skipped files, and a fingerprint of the resulting graph. The default selects the first 500 matches in stable inventory order. Narrow by file/line or raise `--max-findings` to 1000. A true `truncated` flag means additional candidates remain. The temporary workspace and database logs are removed after export. Python/Codex/Claude users without the optional VVAH runtime can still run the inventory and migration independently.

## Meaning of a finding

- **PqcFinding** holds a rule ID, relative path, one-based line (when known), and inventory status. Match only the information on that source line against deployment configuration before choosing a migration. A symmetric/hash match can provide inventory context. A configured hybrid group still needs runtime validation.
- **HAS_PQC_FINDING** points from the smallest unambiguous enclosing function, method, or constructor to its finding. A module-level policy, config setting, or certificate path can have a finding without a callable owner. An ownership tie remains ambiguous.
- **CALLS** follows VVAH’s existing edges from code that depends on a matched wrapper, up to depth three by default. `--trace` labels the path with symbol, file, and one-based source line. Check runtime or integration evidence for dynamic dispatch, native code, and off-repo consumers.

## Embed

From Python with the installed skill's `scripts` directory on its module search path, supply the same bounded plugin to an existing VVAH workspace:

~~~python
from inventory import inventory
from vvah_pqc import PqcInventoryEnricher

candidates = inventory(repository_path)["findings"]
plugin = PqcInventoryEnricher(candidates[:500])
graph = workspace.analyze(repository_path, "payments", plugins=(plugin,))
findings = graph.cypher("MATCH (f:PqcFinding) RETURN f.ruleId, f.sourceFile")
~~~

This integration uses VVAH’s explicit graph-plugin registration. Stock VVAH 1.6’s full-scan CLI permits names on its built-in allowlist. The command above runs the graph plugin directly without model credentials. See [upstream graph plugin contract](https://github.com/visa/visa-vulnerability-agentic-harness/blob/2b4248bd0c91764b0f47ee9dd2f8d985e6ae04e5/vvaharness/context_graph_sdk/docs/plugins.md) and [upstream plugin loader](https://github.com/visa/visa-vulnerability-agentic-harness/blob/2b4248bd0c91764b0f47ee9dd2f8d985e6ae04e5/vvaharness/sdk/README.md).

Infrastructure rows carry the declared AWS resource and property. VVAH marks their ownership as `infrastructure_resource`. Follow the resource references and validate the deployed boundary with its owner. To enable typed infrastructure findings, install the skill's `scripts/requirements-iac.txt` into the Python environment used for the graph run.
