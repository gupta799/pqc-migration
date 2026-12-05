"""Plan, apply, or probe one standalone OpenSSL 3.5+ TLS profile locally."""
import argparse
import difflib
import hashlib
import json
import os
import re
import stat
import subprocess
import tempfile
import sys
from pathlib import Path

HYBRID = "X25519MLKEM768"
CLASSICAL = "X25519"
MODES = {"strict": HYBRID, "transition": HYBRID + "/" + CLASSICAL, "baseline": CLASSICAL}
TOKEN = r"[A-Za-z][A-Za-z0-9_]*"
ASSIGN = re.compile(r"^([ \t]*)([A-Za-z][A-Za-z0-9_]*)([ \t]*=[ \t]*)([A-Za-z0-9.:_/]+)([ \t]*(?:#.*)?)$")
SECTION = re.compile(r"^[ \t]*\[[ \t]*(" + TOKEN + r")[ \t]*\][ \t]*(?:#.*)?$")
MIN, GROUPS = "MinProtocol", "Groups"


def parse(raw, selected):
    """Closed config subset. Reject includes, interpolation, providers and engines."""
    if len(raw) > 65536 or b"\0" in raw:
        raise ValueError("unsupported file size or content")
    lines = raw.decode("utf-8").splitlines(keepends=True)
    data, current = {"": {}}, ""
    for i, line in enumerate(lines):
        line = line.rstrip("\r\n")
        if not line.strip() or line.lstrip().startswith("#"):
            if line.rstrip().endswith("\\"):
                raise ValueError(f"continuation at line {i+1}")
            continue
        if line.rstrip().endswith("\\"):
            raise ValueError(f"continuation at line {i+1}")
        header = SECTION.fullmatch(line)
        if header:
            current = header[1]
            if current in data:
                raise ValueError(f"duplicate section at line {i+1}")
            data[current] = {}
            continue
        match = ASSIGN.fullmatch(line)
        if not match or match[2] in data[current]:
            raise ValueError(f"unsupported syntax or duplicate key at line {i+1}")
        data[current][match[2]] = (i, match)

    def value(section, key):
        return data[section][key][1][4]

    try:
        init = value("", "openssl_conf")
        profiles = value(init, "ssl_conf")
    except KeyError as exc:
        raise ValueError("missing OpenSSL configuration linkage") from exc
    if len({init, profiles}) != 2 or set(data[""]) != {"openssl_conf"} or set(data[init]) != {"ssl_conf"}:
        raise ValueError("use a standalone SSL-only config, without external providers or modules")
    sections = set()
    for alias in data[profiles]:
        target = value(profiles, alias)
        if not re.fullmatch(TOKEN, target) or target in {init, profiles} or target not in data:
            raise ValueError("invalid SSL profile linkage")
        sections.add(target)
    if selected not in data[profiles] or set(data) != sections | {"", init, profiles}:
        raise ValueError("select an SSL profile alias from the SSL profile map")
    if sum(value(profiles, name) == value(profiles, selected) for name in data[profiles]) != 1:
        raise ValueError("selected section is shared by multiple SSL profile aliases")
    for target in sections:
        if not {MIN, GROUPS} <= set(data[target]) <= {MIN, GROUPS, "MaxProtocol"}:
            raise ValueError("every profile must explicitly set MinProtocol and Groups, with optional MaxProtocol only")
        if value(target, MIN) not in {"TLSv1.2", "TLSv1.3"}:
            raise ValueError("unsupported minimum protocol")
        if "MaxProtocol" in data[target] and value(target, "MaxProtocol") != "TLSv1.3":
            raise ValueError("MaxProtocol would prevent TLS 1.3")
    return lines, data[value(profiles, selected)]


def migrate(raw, profile, mode):
    lines, settings = parse(raw, profile)
    old = settings[GROUPS][1][4]
    if old not in {*MODES.values(), HYBRID + ":" + CLASSICAL}:
        raise ValueError("unrecognized group policy; review peer compatibility and migrate manually")
    for key, value in ((MIN, "TLSv1.3"), (GROUPS, MODES[mode])):
        i, match = settings[key]
        old_line = lines[i]
        ending = old_line[len(old_line.rstrip("\r\n")):]
        lines[i] = "".join((match[1], key, match[3], value, match[5], ending))
    return "".join(lines).encode("utf-8")


def atomic_write(file, raw, updated):
    mode = stat.S_IMODE(file.stat().st_mode)
    fd, tmp = tempfile.mkstemp(prefix=".pqc-", dir=file.parent)
    try:
        with os.fdopen(fd, "wb") as out:
            os.fchmod(out.fileno(), mode)
            out.write(updated)
        if file.is_symlink() or file.read_bytes() != raw:
            raise ValueError("config changed after planning")
        os.replace(tmp, file)
    finally:
        Path(tmp).unlink(missing_ok=True)


def ssl_environment(config):
    return dict(CURRENT_ENV, OPENSSL_CONF=str(config), OPENSSL_CONF_INCLUDE="")
CURRENT_ENV = {k: v for k, v in os.environ.items() if not k.startswith(("OPENSSL_", "SSL_CERT_", "PYTHON", "LD_PRELOAD", "DYLD_"))}


def openssl(args, env, **kwargs):
    return subprocess.run(["openssl", *args], env=env, stdout=subprocess.PIPE,
                          stderr=subprocess.STDOUT, timeout=10, text=True, **kwargs)


def verify(raw, profile, mode):
    parse(raw, profile)
    evidence = {"scope": "OpenSSL in-memory TLS handshakes with the exact named profile, not deployed transport or PQ PKI",
                "profile": profile, "policy": mode, "sha256": hashlib.sha256(raw).hexdigest(),
                "checks": [], "verdict": "NOT_VALIDATED"}

    healthy = CLASSICAL if mode == "baseline" else HYBRID
    shared = r"no suitable key share|no shared group"
    cases = [
        ("hybrid_only_peer", "TLSv1.3", HYBRID, "pqc.test", None if mode == "baseline" else HYBRID, shared),
        ("mixed_peer", "TLSv1.3", HYBRID + ":" + CLASSICAL, "pqc.test", healthy, None),
        ("mixed_classical_first", "TLSv1.3", CLASSICAL + ":" + HYBRID, "pqc.test", healthy, None),
        ("classical_only_peer", "TLSv1.3", CLASSICAL, "pqc.test", None if mode == "strict" else CLASSICAL, shared),
        ("tls_1_2_peer", "TLSv1.2", CLASSICAL, "pqc.test", None, r"protocol version|unsupported protocol"),
        ("wrong_hostname", "TLSv1.3", healthy, "wrong.test", None, None),
    ]
    with tempfile.TemporaryDirectory(prefix="pqc-") as scratch:
        work = Path(scratch)
        config, neutral = work / "service.cnf", work / "empty.cnf"
        config.write_bytes(raw)
        neutral.write_text("")
        cert, key = (str(work / item) for item in ["cert.pem", "key.pem"])
        generated = openssl(["req", "-x509", "-newkey", "rsa:2048", "-noenc", "-days", "1",
                             "-subj", "/CN=pqc.test", "-addext", "subjectAltName=DNS:pqc.test",
                             "-keyout", key, "-out", cert], ssl_environment(neutral))
        if generated.returncode:
            raise RuntimeError("could not create ephemeral RSA test certificate")
        evidence["test_certificate_public_key"] = "RSA-2048 (classical)"
        worker = Path(__file__).with_name("tls_memory.py")
        requests = [dict(tls=tls, offered=offered, hostname=hostname)
                    for _, tls, offered, hostname, _, _ in cases]
        probe = subprocess.run([sys.executable, str(worker), profile, cert, key],
                               env=ssl_environment(config), input=json.dumps(requests),
                               text=True, capture_output=True, timeout=30)
        if probe.returncode:
            raise RuntimeError("libssl probe did not run: " + (probe.stderr.strip().splitlines() or ["worker returned no diagnostic"])[-1])
        data = json.loads(probe.stdout)
        evidence["openssl"] = data["libssl"]
        for (label, protocol, offered, _, expected, rejection), found in zip(cases, data["observations"], strict=True):
            if expected:
                passed = (found["result"] == "connected" and found["tls"] == protocol
                          and found["verify_code"] == 0 and found["negotiated"].casefold() == expected.casefold())
            elif label == "wrong_hostname":
                passed = found["result"] == "rejected" and found["side"] == "client" and found["verify_code"] == 62  # X509_V_ERR_HOSTNAME_MISMATCH
            else:
                passed = (found["result"] == "rejected" and found["side"] == "server"
                          and bool(re.search(rejection, " ".join(found["reasons"]), re.I)))
            evidence["checks"].append({"check": label, "offered": offered, "pass": passed, **found})
    if all(check["pass"] for check in evidence["checks"]):
        evidence["verdict"] = "BASELINE_CONFIRMED" if mode == "baseline" else "LOCAL_POLICY_VALIDATED"
    return evidence


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=("plan", "apply", "verify"))
    parser.add_argument("config", type=Path)
    parser.add_argument("--section", required=True, help="profile alias from ssl_conf map")
    parser.add_argument("--mode", required=True, choices=MODES)
    args = parser.parse_args()
    try:
        if args.config.is_symlink() or not args.config.is_file() or args.config.stat().st_size > 65536:
            raise ValueError("choose a regular, small, repository-owned configuration file")
        raw = args.config.read_bytes()
        if args.command == "verify":
            result = verify(raw, args.section, args.mode)
            print(json.dumps(result, indent=2))
            return int(result["verdict"] == "NOT_VALIDATED")
        if args.mode == "baseline":
            raise ValueError("baseline is verify-only")
        updated = migrate(raw, args.section, args.mode)
        if updated != raw and args.command == "apply":
            atomic_write(args.config, raw, updated)
        print("".join(difflib.unified_diff(raw.decode().splitlines(keepends=True),
                                          updated.decode().splitlines(keepends=True),
                                          "before/" + args.config.name, "after/" + args.config.name)), end="")
        return 0
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as exc:
        if args.command == "verify":
            print(json.dumps({"verdict": "NOT_VALIDATED", "error": str(exc)}, indent=2))
        else:
            parser.exit(2, f"No migration applied: {exc}\n")
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
