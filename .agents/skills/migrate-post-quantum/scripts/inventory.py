"""Heuristic crypto inventory. Emits location and rule IDs, never excerpts."""
import argparse
import json
import os
import re
import stat
import subprocess
from collections import Counter
from pathlib import Path

from child_env import local_tool_environment
from aws_iac import scan_aws_iac
from k8s_ingress import scan_k8s_ingress

RULES = {
    "hybrid_configuration": r"\b(?:X25519MLKEM768|SecP256r1MLKEM768|SecP384r1MLKEM1024)\b",
    "pqc_primitive": r"\b(?:ML[-_]?KEM(?:[-_]?(?:512|768|1024))?|ML[-_]?DSA(?:[-_]?(?:44|65|87))?|SLH[-_]?DSA)\b",
    "prestandard_pq": r"\b(?:X25519Kyber768Draft00|Kyber(?:512|768|1024)?|Dilithium[235]?)\b",
    "transport_policy": r"\b(?:TLSv?1[._][0-3]|VersionTLS1[0-3]|ssl_protocols|ssl_conf_command|MinProtocol|CurvePreferences|SSLContext|SSL_CTX_(?:set|new)\w*|minimumProtocolVersion)\b",
    "transport_group": r"\b(?:x25519|secp256r1|prime256v1|ffdhe2048)\b|\bGroups\s*=",
    "key_establishment": r"\b(?:ECDH(?:E)?|Diffie[- ]Hellman|crypto/ecdh|dh\.generate_parameters|KeyAgreement\.getInstance|createECDH)\b",
    "public_key_encryption": r"\b(?:RSA[-_/]OAEP(?:-256)?|RSA/ECB/\w+|OAEPWith\w+|padding\.OAEP|publicEncrypt|privateDecrypt|EVP_PKEY_encrypt)\b",
    "signature_or_key": r"\b(?:RSA|ECDSA|Ed25519|Ed448|EdDSA|RS(?:256|384|512)|ES(?:256|384|512)|PS(?:256|384|512)|SHA(?:256|384|512)withRSA|generateKeyPair(?:Sync)?)\b",
    "pki_or_jwt": r"\b(?:x509|X\.509|load_cert_chain|certificate_authority|trusted_ca|trustStore|keyStore|jwt\.(?:decode|encode|verify|sign)|SignedJWT|mTLS)\b",
    "provider_or_managed": r"\b(?:aws_kms_key|aws_lb_listener|ssl_policy|google_kms_crypto_key|azure_key_vault|PKCS[#_-]?11|CloudHSM|bouncycastle|liboqs|OpenSSL|rustls|crypto/tls|node:crypto|cryptography\.hazmat|javax\.crypto|KeyManagementServiceClient|KMSClient|KmsClient)\b",
    "symmetric_or_hash": r"\b(?:AES[-_ ]?GCM|AES[-_ ]?256|AESGCM|HMAC|HmacSHA\d+|ChaCha20(?:Poly1305)?|SHA[-_ ]?(?:256|384|512))\b",
}
RULES = {name: re.compile(pattern, re.I) for name, pattern in RULES.items()}
TEXT = set(".c .h .cpp .hpp .cc .cs .go .java .kt .rs .py .js .mjs .cjs .ts .tsx .rb .php .swift .scala .sh .ps1 .tf .tfvars .hcl .template .cfn .yaml .yml .json .toml .xml .conf .cnf .ini .cfg .properties .gradle .kts .lock .mod .sum .proto .txt".split())
NAMES = {"dockerfile", "containerfile", "makefile", "jenkinsfile", "gemfile"}
MANIFESTS = {"package.json", "package-lock.json", "pnpm-lock.yaml", "yarn.lock", "go.mod",
             "go.sum", "cargo.toml", "cargo.lock", "pyproject.toml", "uv.lock", "poetry.lock",
             "pom.xml", "build.gradle", "build.gradle.kts", "gemfile", "gemfile.lock"}
DEPENDENCY = re.compile(r"(?i)\b(?:cryptography|pyopenssl|pycryptodome|pynacl|jose|jsonwebtoken|"
                        r"bouncycastle|bcprov|bcpkix|tink|openssl|rustls|ring|aws-lc-rs|"
                        r"liboqs|oqs|libsodium|golang\.org/x/crypto)\b")
METADATA = set(".pem .cer .crt .der .p7b .key .p12 .pfx .jks .keystore .pub".split())
SKIP = {".git", ".hg", ".svn", ".venv", "venv", "node_modules", "__pycache__", ".terraform", "target", "vendor", "dist", "build"}
LIMIT = 1024 * 1024


def candidates(root):
    env = dict(local_tool_environment(), GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL=os.devnull,
               GIT_TERMINAL_PROMPT="0", GIT_OPTIONAL_LOCKS="0")
    git = ["git", "-c", "core.fsmonitor=false", "-C", str(root)]
    try:
        top = subprocess.run(git + ["rev-parse", "--show-toplevel"],
                             capture_output=True, text=True, timeout=10, env=env)
    except FileNotFoundError:
        top = None
    if top and top.returncode == 0 and Path(top.stdout.rstrip("\n")).resolve() == root:
        raw = subprocess.run(git + ["ls-files", "-z", "--cached", "--others", "--exclude-standard"],
                             capture_output=True, check=True, timeout=30, env=env).stdout
        return "git", sorted({os.fsdecode(item) for item in raw.split(b"\0") if item}), 0
    files, excluded = [], 0
    def walk_error(exc):
        raise exc
    for folder, dirs, names in os.walk(root, followlinks=False, onerror=walk_error):
        kept = sorted(d for d in dirs if d not in SKIP and not (Path(folder) / d).is_symlink())
        excluded += len(dirs) - len(kept)
        dirs[:] = kept
        files.extend((Path(folder) / name).relative_to(root).as_posix() for name in names)
    return "walk", sorted(files), excluded


def inventory(root):
    root = Path(root).resolve(strict=True)
    if not root.is_dir():
        raise ValueError("repository must be a directory")
    scope, files, excluded = candidates(root)
    covered = Counter(candidates=len(files), excluded_directories=excluded)
    rows = []
    iac_gaps = []
    for relative in files:
        path = root / relative
        ext, name = path.suffix.lower(), path.name.lower()
        try:
            if path.resolve() != path:
                covered["skipped_symlink"] += 1
                continue
            meta = path.lstat()
            if not stat.S_ISREG(meta.st_mode):
                covered["skipped_nonregular"] += 1
                continue
            if ext in METADATA:
                rows.append({"path": relative, "line": None, "rule": "key_or_cert_path", "status": "metadata_only"})
                covered["metadata_only"] += 1
                continue
            if ext not in TEXT and name not in NAMES and not name.startswith("dockerfile."):
                covered["skipped_extension"] += 1
                continue
            if meta.st_size > LIMIT:
                covered["skipped_size"] += 1
                continue
            fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0))
            with os.fdopen(fd, "rb") as source:
                if not stat.S_ISREG(os.fstat(source.fileno()).st_mode):
                    covered["skipped_nonregular"] += 1
                    continue
                raw = source.read(LIMIT + 1)
            if len(raw) > LIMIT:
                covered["skipped_size"] += 1
                continue
            if b"\0" in raw:
                covered["skipped_binary_or_encoding"] += 1
                continue
            content = raw.decode("utf-8-sig")
        except UnicodeError:
            covered["skipped_binary_or_encoding"] += 1
            continue
        except (OSError, RuntimeError):
            covered["skipped_missing_or_unreadable"] += 1
            continue
        covered["scanned"] += 1
        for family, scan in (("aws_iac", scan_aws_iac), ("k8s_ingress", scan_k8s_ingress)):
            findings, status = scan(relative, content)
            if status:
                covered[f"{family}_{status}"] += 1
                rows.extend(findings)
                if status != "parsed":
                    iac_gaps.append({"path": relative, "scanner": family, "reason": status})
        is_manifest = name in MANIFESTS or name.startswith(("requirements", "constraints"))
        for line_no, line in enumerate(content.splitlines(), 1):
            if not line.strip() or line.lstrip().startswith(("#", "//", "/*", "*", ";", "<!--")):
                continue
            if is_manifest and DEPENDENCY.search(line):
                rows.append({"path": relative, "line": line_no, "rule": "crypto_dependency", "status": "candidate"})
            for rule, pattern in RULES.items():
                if pattern.search(line):
                    rows.append({"path": relative, "line": line_no, "rule": rule, "status": "candidate"})
    return {"schema_version": 1, "scope": scope, "coverage": dict(sorted(covered.items())),
            "aws_iac_gaps": iac_gaps, "findings": rows, "claim": "heuristic static candidates only; runtime coverage unknown"}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("repository")
    parser.add_argument("--require-aws-iac", action="store_true",
                        help="exit 2 if a candidate infrastructure file could not be parsed")
    args = parser.parse_args()
    try:
        report = inventory(args.repository)
        print(json.dumps(report, indent=2))
        if args.require_aws_iac and report["aws_iac_gaps"]:
            parser.exit(2, "AWS IaC coverage incomplete. See aws_iac_gaps in the JSON report.\n")
    except (OSError, ValueError, subprocess.SubprocessError) as exc:
        parser.exit(2, f"Inventory incomplete: {exc}\n")
