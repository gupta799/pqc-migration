"""Publish PQC inventory candidates in a VVAH 1.6 graph and trace their callers."""
import argparse
import hashlib
import json
import sys
import time
from collections import defaultdict
from pathlib import Path, PurePosixPath
from tempfile import TemporaryDirectory

from inventory import inventory


PLUGIN_NAME = "pqc-migration"
PLUGIN_VERSION = "1.1.0"
CALLABLE = {"Function", "Method", "Constructor"}
MAX_FINDINGS = 1000
FINDINGS_QUERY = """MATCH (f:PqcFinding)
RETURN f.id AS id, f.sourceFile AS path, f.sourceLine AS line, f.ruleId AS rule,
       f.evidenceStatus AS status, f.ownership AS ownership,
       f.pluginName AS plugin, f.pluginVersion AS plugin_version, f.awsIac AS aws_iac
ORDER BY path, line, rule, id"""
OWNERS_QUERY = """MATCH (s)-[:HAS_PQC_FINDING]->(f:PqcFinding)
RETURN f.id AS finding, s.id AS symbol_id, s.name AS symbol,
       s.filePath AS file, s.startLine AS first"""


def location(entity):
    return {"symbol": entity.name, "file": entity.file_path,
            "line": entity.start_line + 1 if entity.start_line is not None else None}


class PqcInventoryEnricher:
    """A post-derivation GraphEnricher; only its supplied local inventory enters the graph."""

    def __init__(self, findings):
        from vvaharness.context_graph_sdk import PluginMetadata, PluginPhase

        self.metadata = PluginMetadata(PluginPhase.POST_DERIVATION, 10, PLUGIN_NAME, PLUGIN_VERSION)
        self.findings = tuple(findings)
        if len(self.findings) > MAX_FINDINGS:
            raise ValueError(f"select up to {MAX_FINDINGS} inventory candidates per analysis")

    def enrich(self, context):
        from vvaharness.context_graph_sdk import GraphEdge, GraphMutation, GraphNode, freeze_properties

        def check_deadline():
            if context.cancellation.is_cancelled or time.monotonic() >= context.deadline_monotonic:
                raise TimeoutError("PQC inventory graph enrichment interrupted")

        files = {r["path"] for r in self.findings if r["line"] is not None and "aws_iac" not in r}
        symbols = defaultdict(list)
        for node in context.graph.nodes:
            check_deadline()
            if not CALLABLE.intersection(node.labels):
                continue
            props = node.properties.to_dict()
            if props.get("filePath") in files:
                first, last = props.get("startLine"), props.get("endLine")
                if isinstance(first, int) and isinstance(last, int):
                    symbols[props["filePath"]].append((first, last, node.id))

        project = context.project.project_id
        nodes, edges = [], []
        iac_occurrences = defaultdict(int)
        for record in self.findings:
            check_deadline()
            path, line, rule = record["path"], record["line"], record["rule"]
            owners = []
            iac = record.get("aws_iac")
            if line is not None and iac is None:
                owners = [(last - first, symbol) for first, last, symbol in symbols[path]
                          if first <= line - 1 <= last]
            owners.sort()
            if iac is not None:
                ownership = "infrastructure_resource"
            elif not owners:
                ownership = "no_enclosing_callable"
            elif len(owners) > 1 and owners[0][0] == owners[1][0]:
                ownership = "ambiguous_enclosing_callable"
            else:
                ownership = "mapped"
            identity = [path, line, rule]
            props = {"sourceFile": path, "sourceLine": line or 0, "ruleId": rule,
                     "evidenceStatus": record["status"], "ownership": ownership}
            if iac is not None:
                identity.extend([iac["resource_type"], iac["resource"], iac["property"]])
                # In a compact List even repeated, unnamed IaC items can share a line.
                coordinate = tuple(identity)
                iac_occurrences[coordinate] += 1
                if iac_occurrences[coordinate] > 1:
                    identity.append(iac_occurrences[coordinate])
                fields = ("resource_type", "resource", "property", "classification", "value", "key_usage", "control")
                props["awsIac"] = {k: iac[k] for k in fields if k in iac}
            key = json.dumps(identity, ensure_ascii=True, separators=(",", ":"))
            local_id = "pqc:finding:" + hashlib.sha256(key.encode()).hexdigest()
            finding = GraphNode(project, local_id, ("PqcFinding",), freeze_properties(props))
            nodes.append(finding)
            if ownership == "mapped":
                edges.append(GraphEdge(project, owners[0][1], "HAS_PQC_FINDING", finding.id))
        return GraphMutation(project, tuple(nodes), tuple(edges))


def read_findings(graph, expected, trace, depth):
    from vvaharness.context_graph_sdk import ImpactLimits

    if not expected:
        return []
    findings = graph.cypher(FINDINGS_QUERY)
    if findings.truncated or len(findings.rows) != expected:
        raise RuntimeError("graph query did not return the complete selected inventory")
    rows = [row.to_dict() for row in findings.rows]
    owners = {}
    if any(row["ownership"] == "mapped" for row in rows):
        ownership = graph.cypher(OWNERS_QUERY)
        if ownership.truncated:
            raise RuntimeError("graph query did not return every ownership edge")
        owners = {row["finding"]: row.to_dict() for row in ownership.rows}
    paths = {}
    for row in rows:
        row["line"] = row["line"] or None
        if row.get("aws_iac") is None:
            row.pop("aws_iac", None)
        if row["ownership"] != "mapped":
            continue
        owner = owners[row["id"]]
        row["owner"] = {"symbol": owner["symbol"], "file": owner["file"], "line": owner["first"] + 1}
        if trace:
            symbol = owner["symbol_id"]
            if symbol not in paths:
                impact = graph.impact(symbol, "upstream", limits=ImpactLimits(max_depth=depth),
                                      relationship_types=("CALLS",))
                # VVAH returns callee to caller. Show paths from entry point to finding.
                paths[symbol] = [[location(n) for n in reversed(p.nodes)] for p in impact.paths]
            row["caller_paths"] = paths[symbol]
    return rows


def analyze(repo, file=None, line=None, trace=False, depth=3, limit=500):
    from contextlib import chdir

    import vvaharness
    from vvaharness.context_graph_sdk import Workspace, QueryLimits
    from vvaharness.context_graph_sdk.backends.arcadedb import ArcadeDBBackendFactory

    root = Path(repo).resolve(strict=True)
    if not root.is_dir() or not 1 <= limit <= MAX_FINDINGS or not 1 <= depth <= 5:
        raise ValueError("invalid repository or graph bounds")
    if line is not None and (file is None or line < 1):
        raise ValueError("--line requires --file and a positive one-based line number")
    if trace and line is None:
        raise ValueError("--trace requires a specific --file and --line")
    if file is not None:
        relative = PurePosixPath(file)
        if relative.is_absolute() or ".." in relative.parts or not relative.parts:
            raise ValueError("--file must be a repository-relative path")
        file = str(relative)
    report = inventory(root)
    selected = [r for r in report["findings"] if
                (file is None or r["path"] == file) and (line is None or r["line"] == line)]
    plugin = PqcInventoryEnricher(selected[:limit])
    with TemporaryDirectory(prefix="pqc-vvah-") as temp:
        # ArcadeDB writes process-local logs. Keep them with the disposable snapshot.
        bounds = QueryLimits(timeout_seconds=30, memory_bytes=1024**3,
                             row_limit=MAX_FINDINGS + 1, byte_limit=8 * 1024**2)
        with chdir(temp), Workspace(Path(temp) / "graph", ArcadeDBBackendFactory(),
                                    default_query_limits=bounds) as workspace:
            graph = workspace.analyze(root, "pqc", plugins=(plugin,))
            rows = read_findings(graph, len(plugin.findings), trace, depth)
            snapshot = workspace.snapshot_info("pqc")
    return {"plugin": PLUGIN_NAME, "plugin_version": PLUGIN_VERSION, "vvah_version": vvaharness.__version__,
            "phase": "post_derivation", "snapshot_fingerprint": snapshot.fingerprint,
            "graph_nodes": snapshot.node_count, "graph_edges": snapshot.edge_count,
            "aws_iac_gaps": report["aws_iac_gaps"],
            "inventory_coverage": report["coverage"], "inventory_candidates": len(report["findings"]),
            "selected_candidates": len(selected), "published_candidates": len(rows),
            "truncated": len(selected) > limit, "findings": rows}


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("repo", type=Path)
    p.add_argument("--file", help="filter by repository-relative inventory path")
    p.add_argument("--line", help="filter by one-based inventory line", type=int)
    p.add_argument("--trace", action="store_true", help="trace callers of findings at the selected source line")
    p.add_argument("--depth", type=int, default=3, choices=range(1, 6))
    p.add_argument("--max-findings", type=int, default=500, help="maximum number of candidates to publish (1–1000)")
    args = p.parse_args()
    try:
        result = analyze(args.repo, args.file, args.line, args.trace, args.depth, args.max_findings)
    except Exception as exc:
        print(json.dumps({"status": "graph_unavailable" if isinstance(exc, ImportError) else "graph_failed",
                          "detail": str(exc), "error": type(exc).__name__}), file=sys.stderr)
        return 2
    print(json.dumps(result, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
