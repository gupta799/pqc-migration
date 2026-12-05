"""Read AWS Load Balancer Controller declarations in rendered Kubernetes YAML/JSON."""
import json
import re
from pathlib import Path

from aws_iac import classify_elb_policy

PREFIX = "alb.ingress.kubernetes.io/"
INGRESS_APIS = {"networking.k8s.io/v1", "networking.k8s.io/v1beta1", "extensions/v1beta1"}
PARAMS_API = "elbv2.k8s.aws/v1beta1"
CANDIDATE = re.compile(r"""(?m)(?:^|[\s,{])["']?kind["']?\s*:\s*["']?(?:Ingress(?:ClassParams|List)?|List)\b""")
NAME = re.compile(r"[a-z0-9](?:[a-z0-9.-]{0,251}[a-z0-9])?\Z")


def _fields(node):
    """Keep key marks for property lines and decline ambiguous YAML mappings."""
    if node is None or node.id != "mapping":
        return {}
    result = {}
    for key, value in node.value:
        if key.id != "scalar" or key.value in result or key.value == "<<":
            raise ValueError("unresolved mapping")
        result[key.value] = (value, key.start_mark.line + 1)
    return result


def _node(fields, key):
    return fields[key][0] if key in fields else None


def _scalar(node):
    return node.value if node is not None and node.id == "scalar" else ""


def _name(node, fallback):
    text = _scalar(node)
    return text if NAME.fullmatch(text) else fallback


def _ingress_rows(path, document):
    top = _fields(document)
    api, kind = (_scalar(_node(top, key)) for key in ("apiVersion", "kind"))
    params = (api, kind) == (PARAMS_API, "IngressClassParams")
    if not params and (api not in INGRESS_APIS or kind != "Ingress"):
        return []
    metadata = _fields(_node(top, "metadata"))
    spec = _fields(_node(top, "spec"))
    annotations = _fields(_node(metadata, "annotations"))
    resource = _name(_node(metadata, "name"), "<name-unspecified>")
    if params:
        policy_key, cert_key = "sslPolicy", "certificateArn"
        fields = spec
        control = "ingress_class_parameters"
    else:
        classname = (_scalar(_node(spec, "ingressClassName"))
                     or _scalar(_node(annotations, "kubernetes.io/ingress.class")))
        if classname != "alb" and not any(key.startswith(PREFIX) for key in annotations):
            return []
        namespace = _name(_node(metadata, "namespace"), "<namespace-unspecified>")
        resource = f"{namespace}/{resource}"
        policy_key, cert_key = PREFIX + "ssl-policy", PREFIX + "certificate-arn"
        fields = annotations
        control = "ingress_annotation"

    def row(rule, status, key, line, classification, value=None):
        details = {"resource_type": kind, "resource": resource, "property": key,
                   "classification": classification, "control": control}
        if value is not None:
            details["value"] = value
        return {"rule": rule, "status": status, "path": path, "line": line, "aws_iac": details}

    rows = []
    if policy_key in fields:
        node, line = fields[policy_key]
        policy = _scalar(node)
        literal = policy if re.fullmatch(r"ELBSecurityPolicy-[A-Za-z0-9-]+", policy) else None
        classification, safe_policy = classify_elb_policy(literal)
        status = "unresolved" if classification == "unresolved" else "declared"
        rows.append(row("aws_ingress_tls_policy", status, policy_key,
                        line, classification, safe_policy))
    elif not params:
        ports = _node(fields, PREFIX + "listen-ports")
        # A certificate annotation defaults the controller to HTTPS only when listen-ports is absent.
        https = ports is None and bool(_scalar(_node(fields, cert_key)))
        if ports is not None:
            try:
                configured = json.loads(_scalar(ports))
            except (ValueError, RecursionError):
                configured = None
            if isinstance(configured, list):
                https = any(isinstance(item, dict) and "HTTPS" in item for item in configured)
            else:
                rows.append(row("aws_ingress_listener_protocol", "unresolved", PREFIX + "listen-ports",
                                fields[PREFIX + "listen-ports"][1], "unresolved"))
        if https:
            anchor = fields.get(PREFIX + "listen-ports", fields.get(cert_key))
            rows.append(row("aws_ingress_tls_policy", "implicit", policy_key,
                            anchor[1], "controller_or_group_policy"))

    if cert_key in fields:
        # Do not output certificate identifiers, ARNs, account IDs, or template expressions.
        rows.append(row("aws_ingress_certificate_reference", "declared", cert_key,
                        fields[cert_key][1], "certificate_reference"))
    return rows


def scan_k8s_ingress(path, content):
    """Return findings and parser coverage for candidate rendered Ingress manifests."""
    if Path(path).suffix.lower() not in {".yaml", ".yml", ".json"}:
        return [], None
    if not CANDIDATE.search(content) or not any(marker in content for marker in (
            PREFIX, "ingressClassName", "kubernetes.io/ingress.class", PARAMS_API)):
        return [], None
    try:
        import yaml
    except ImportError:
        return [], "missing_dependency"

    rows = []
    try:
        for document in yaml.compose_all(content, Loader=yaml.SafeLoader):
            top = _fields(document)
            kind, api = (_scalar(_node(top, k)) for k in ("kind", "apiVersion"))
            items = _node(top, "items")
            if (kind == "List" and api == "v1") or (kind == "IngressList" and api in INGRESS_APIS):
                if items is not None and items.id == "sequence":
                    for item in items.value:
                        rows.extend(_ingress_rows(path, item))
            else:
                rows.extend(_ingress_rows(path, document))
    except (yaml.YAMLError, ValueError, RecursionError):
        # Avoid emitting partial results or parser errors containing source excerpts.
        return [], "unsupported" if "{{" in content else "parse_error"
    return rows, "parsed"
