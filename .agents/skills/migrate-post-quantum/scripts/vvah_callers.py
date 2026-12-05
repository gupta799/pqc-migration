"""Map a source location from the crypto inventory to callers using VVAH 1.6."""
import argparse
import json
import sys
from pathlib import Path, PurePosixPath
from tempfile import TemporaryDirectory

# Only consider callable declarations. A module-level policy setting has no
# enclosing callable and should go back to the infrastructure inventory.
ENCLOSING_CALLABLE = """
MATCH (s) WHERE s.filePath = $path AND s.startLine <= $line AND s.endLine >= $line
AND ('Function' IN labels(s) OR 'Method' IN labels(s) OR 'Constructor' IN labels(s))
RETURN s.id AS id, s.name AS name, s.startLine AS first, s.endLine AS last
ORDER BY first, last, id LIMIT 65
"""


def location(entity):
    return {"symbol": entity.name, "file": entity.file_path,
            "line": entity.start_line + 1 if entity.start_line is not None else None}


def trace(repo, file, line, depth):
    from contextlib import chdir

    import vvaharness
    from vvaharness.context_graph_sdk import Workspace, ImpactLimits
    from vvaharness.context_graph_sdk.backends.arcadedb import ArcadeDBBackendFactory

    if repo.is_symlink() or not repo.is_dir():
        raise ValueError("provide a local repository directory")
    relative = PurePosixPath(file)
    if relative.is_absolute() or ".." in relative.parts or not relative.parts:
        raise ValueError("--file must be a path inside the repository")
    repo = repo.resolve()
    source = repo / relative
    if source.resolve() != source or not source.is_file() or line < 1:
        raise ValueError("select a regular source file and a positive, one-based line number")
    with TemporaryDirectory(prefix="pqc-vvah-") as scratch:
        # Embedded ArcadeDB also creates logs relative to the process directory.
        with chdir(scratch), Workspace(Path(scratch) / "graph", ArcadeDBBackendFactory()) as workspace:
            graph = workspace.analyze(repo, "pqc")
            snapshot = workspace.snapshot_info("pqc")
            report = {"graph_engine": "vvaharness.context_graph_sdk", "vvah_version": vvaharness.__version__,
                      "snapshot_fingerprint": snapshot.fingerprint, "source": {"file": str(relative), "line": line},
                      "depth": depth, "edge_type": "CALLS", "line_number_base": 1, "caller_paths": []}
            matches = graph.cypher(ENCLOSING_CALLABLE, {"path": str(relative), "line": line - 1})
            if matches.truncated or len(matches.rows) > 64:
                raise ValueError("enclosing-symbol query exceeded its result limit")
            candidates = [r.to_dict() for r in matches.rows]
            if not candidates:
                return dict(report, status="no_enclosing_callable")
            width = min(c["last"] - c["first"] for c in candidates)
            roots = [c for c in candidates if c["last"] - c["first"] == width]
            if len(roots) != 1:
                return dict(report, status="ambiguous_enclosing_callable")
            result = graph.impact(roots[0]["id"], "upstream", limits=ImpactLimits(max_depth=depth),
                                  relationship_types=("CALLS",))
            # The SDK traverses callee -> callers. Show human reading order, entry -> callee.
            paths = [[location(node) for node in reversed(path.nodes)] for path in result.paths]
            return dict(report, status="mapped", callee=location(result.symbol), caller_paths=paths)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("repo", type=Path)
    parser.add_argument("--file", required=True, help="repository-relative file from inventory JSON")
    parser.add_argument("--line", required=True, type=int, help="one-based inventory line")
    parser.add_argument("--depth", type=int, default=3, choices=range(1, 6))
    args = parser.parse_args()
    try:
        report = trace(args.repo, args.file, args.line, args.depth)
    except ImportError as exc:
        print(json.dumps({"status": "graph_unavailable", "detail": str(exc),
                          "action": "Run with a VVAH 1.6 graph-enabled Python environment."}), file=sys.stderr)
        return 2
    except Exception as exc:
        print(json.dumps({"status": "graph_failed", "error": type(exc).__name__, "detail": str(exc)}), file=sys.stderr)
        return 2
    print(json.dumps(report, indent=2))
    return 0 if report["status"] == "mapped" else 1


if __name__ == "__main__":
    raise SystemExit(main())
