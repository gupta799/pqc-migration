"""Read selected AWS infrastructure declarations without resolving or applying them."""
from dataclasses import dataclass
import json
import re


# Short allowlists from the AWS ELB policy group tables and the KMS key spec reference.
# Unknown policy names do not establish capability, even if their names contain "PQ".
CLASSICAL_POLICIES = set("""
ELBSecurityPolicy-2016-08
ELBSecurityPolicy-TLS-1-1-2017-01
ELBSecurityPolicy-TLS-1-2-2017-01
ELBSecurityPolicy-TLS-1-2-Ext-2018-06
ELBSecurityPolicy-TLS13-1-0-2021-06
ELBSecurityPolicy-TLS13-1-1-2021-06
ELBSecurityPolicy-TLS13-1-2-2021-06
ELBSecurityPolicy-TLS13-1-2-Res-2021-06
ELBSecurityPolicy-TLS13-1-3-2021-06
ELBSecurityPolicy-FS-1-2-Res-2019-08
ELBSecurityPolicy-FS-1-2-Res-2020-10
""".split())
PQ_POLICIES = set("""
ELBSecurityPolicy-TLS13-1-3-PQ-2025-09
ELBSecurityPolicy-TLS13-1-2-PQ-2025-09
ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09
ELBSecurityPolicy-TLS13-1-2-Ext1-PQ-2025-09
ELBSecurityPolicy-TLS13-1-2-Ext2-PQ-2025-09
ELBSecurityPolicy-TLS13-1-0-PQ-2025-09
ELBSecurityPolicy-TLS13-1-3-CNSA2-INTEROP1-FIPS-PQ-2026-07
ELBSecurityPolicy-TLS13-1-2-CNSA2-INTEROP2-FIPS-PQ-2026-07
""".split())
CLASSICAL_KEYS = set("""
RSA_2048 RSA_3072 RSA_4096 ECC_NIST_P256 ECC_NIST_P384 ECC_NIST_P521
ECC_SECG_P256K1 ECC_NIST_EDWARDS25519 SM2
""".split())
PQ_KEYS = set("ML_DSA_44 ML_DSA_65 ML_DSA_87 ML_KEM_512 ML_KEM_768 ML_KEM_1024".split())
SYMMETRIC_KEYS = set("SYMMETRIC_DEFAULT HMAC_224 HMAC_256 HMAC_384 HMAC_512".split())
KEY_USAGES = set("SIGN_VERIFY ENCRYPT_DECRYPT KEY_AGREEMENT GENERATE_VERIFY_MAC ENCAPSULATE_DECAPSULATE".split())


# CloudFormation AWS::CloudFront::Distribution ViewerCertificate / MinimumProtocolVersion.
# A viewer security policy sets a protocol floor and ciphers. It does not record
# the protocol or key exchange actually negotiated for any connection.
VIEWER_POLICIES = frozenset({
    "SSLv3", "TLSv1", "TLSv1_2016", "TLSv1.1_2016", "TLSv1.2_2018",
    "TLSv1.2_2019", "TLSv1.2_2021", "TLSv1.2_2025", "TLSv1.3_2025",
})


def classify_cloudfront(field, literal):
    """Return the classification and an allowlisted public policy identifier."""
    if field in {"acm_certificate_arn", "iam_certificate_id"}:
        return "certificate_reference", None
    if field != "minimum_protocol_version":
        raise ValueError("unsupported CloudFront viewer certificate field")
    if not isinstance(literal, str):
        return "unresolved", None
    if literal in VIEWER_POLICIES:
        return "protocol_floor_only", literal
    return "unclassified_policy", None


def classify_elb_policy(value):
    if value in CLASSICAL_POLICIES:
        return "classical_policy", value
    if value in PQ_POLICIES:
        return "pq_capable_policy", value
    return ("unresolved" if value is None else "unclassified_policy"), None


def classify_key(value):
    for group, supported in (("classical_asymmetric", CLASSICAL_KEYS), ("pq_asymmetric", PQ_KEYS),
                             ("symmetric", SYMMETRIC_KEYS)):
        if value in supported:
            return group, value
    return ("unresolved" if value is None else "unclassified_key_spec"), None


# Each property path is relative to a resource body. Match direct children at every step.
KMS = ("aws_kms_key", "AWS::KMS::Key")
LISTENER = ("aws_lb_listener", "aws_alb_listener", "AWS::ElasticLoadBalancingV2::Listener")
CLOUDFRONT = ("aws_cloudfront_distribution", "AWS::CloudFront::Distribution")
S3 = ("aws_s3_bucket_server_side_encryption_configuration", "AWS::S3::Bucket")
TYPES = (*KMS, *LISTENER, *CLOUDFRONT, *S3)
PROPERTIES = {
    "key_spec": ("customer_master_key_spec", "KeySpec"),
    "key_usage": ("key_usage", "KeyUsage"),
    "protocol": ("protocol", "Protocol"),
    "ssl_policy": ("ssl_policy", "SslPolicy"),
    "certificate": ("certificate_arn", "Certificates"),
    "minimum_protocol_version": ("viewer_certificate.minimum_protocol_version",
                                 "DistributionConfig.ViewerCertificate.MinimumProtocolVersion"),
    "default_certificate": ("viewer_certificate.cloudfront_default_certificate",
                            "DistributionConfig.ViewerCertificate.CloudFrontDefaultCertificate"),
    "acm_certificate_arn": ("viewer_certificate.acm_certificate_arn",
                            "DistributionConfig.ViewerCertificate.AcmCertificateArn"),
    "iam_certificate_id": ("viewer_certificate.iam_certificate_id",
                           "DistributionConfig.ViewerCertificate.IamCertificateId"),
    "kms_master_key_id": ("rule.apply_server_side_encryption_by_default.kms_master_key_id",
                          "BucketEncryption.ServerSideEncryptionConfiguration.ServerSideEncryptionByDefault.KMSMasterKeyID"),
}
FIELDS = {**dict.fromkeys(KMS, ("key_spec", "key_usage")),
          **dict.fromkeys(LISTENER, ("protocol", "ssl_policy", "certificate")),
          **dict.fromkeys(CLOUDFRONT, ("minimum_protocol_version", "default_certificate",
                                       "acm_certificate_arn", "iam_certificate_id")),
          **dict.fromkeys(S3, ("kms_master_key_id",))}


@dataclass(frozen=True)
class Field:
    line: int
    literal: str | None
    indirect: bool = False


def _safe_literal(value):
    return None if any(marker in value for marker in ("${", "%{", "{{")) else value


def _findings(path, kind, resource, line, fields):
    results = []
    cfn = kind.startswith("AWS::")
    if not resource or not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_-]*", resource):
        resource = "<unresolved-name>"

    def add(field, rule, item, classification, value=None, **details):
        if item and item.indirect:
            classification, value = "unresolved", None
        status = ("implicit" if item is None else "unresolved" if classification == "unresolved" else "declared")
        prop = PROPERTIES[field][int(cfn)]
        info = {"resource_type": kind, "resource": resource, "property": prop,
                "classification": classification, **details}
        if value is not None:
            info["value"] = value
        results.append({"path": path, "line": item.line if item else line,
                        "rule": rule, "status": status, "aws_iac": info})

    def one(field):
        entries = fields.get(field, [])
        return entries[0] if entries else None

    if kind in KMS:
        spec = one("key_spec")
        usage = one("key_usage")
        details = {"key_usage": usage.literal} if usage and usage.literal in KEY_USAGES else {}
        category, value = classify_key(spec.literal) if spec else ("provider_default", None)
        add("key_spec", "aws_kms_key_spec", spec, category, value, **details)
    elif kind in LISTENER:
        protocol, policy = one("protocol"), one("ssl_policy")
        secure = protocol and protocol.literal in {"HTTPS", "TLS"}
        if protocol and protocol.literal in {"HTTP", "TCP", "UDP", "TCP_UDP", "GENEVE", "QUIC", "TCP_QUIC"}:
            return []
        if policy or secure:
            category, value = classify_elb_policy(policy.literal) if policy else ("provider_default", None)
            add("ssl_policy", "aws_elb_tls_policy", policy, category, value)
        elif protocol and protocol.literal is None:
            add("protocol", "aws_elb_listener_protocol", protocol, "unresolved")
        if cert := one("certificate"):
            add("certificate", "aws_elb_certificate", cert, "certificate_reference")
    elif kind in CLOUDFRONT:
        # The CloudFront default certificate makes AWS select the viewer policy,
        # even when the resource also declares a custom minimum.
        default = one("default_certificate")
        minimum = one("minimum_protocol_version")
        if default and default.literal == "true":
            add("default_certificate", "aws_cloudfront_viewer_policy", default, "service_default_viewer_policy")
        elif default and default.literal != "false":
            add("default_certificate", "aws_cloudfront_viewer_policy", default, "unresolved")
        elif minimum:
            category, value = classify_cloudfront("minimum_protocol_version", minimum.literal)
            add("minimum_protocol_version", "aws_cloudfront_viewer_policy", minimum, category, value)
        for key in ("acm_certificate_arn", "iam_certificate_id"):
            if item := one(key):
                category, value = classify_cloudfront(key, item.literal)
                add(key, "aws_cloudfront_certificate", item, category, value)
    elif kind in S3:
        for item in fields.get("kms_master_key_id", []):
            add("kms_master_key_id", "aws_s3_kms_custody", item, "custody_reference")
    return results


def _hcl_children(node, kind):
    return [child for child in node.named_children if child.type == kind]


def _hcl_label(node):
    if node.type == "identifier":
        return node.text.decode()
    if node.type == "string_lit":
        parts = _hcl_children(node, "template_literal")
        if len(parts) == 1:
            return _safe_literal(parts[0].text.decode())
    return None


def _hcl_field(body, path):
    if body is None:
        return
    for node in body.named_children:
        parts = node.named_children
        if node.type not in {"attribute", "block"} or not parts:
            continue
        name = _hcl_label(parts[0])
        if name == "dynamic" and node.type == "block" and _hcl_label(parts[1]) == path[0]:
            yield Field(node.start_point.row + 1, None, indirect=True)
        elif name == path[0]:
            if len(path) > 1 and node.type == "block":
                for child_body in _hcl_children(node, "body"):
                    yield from _hcl_field(child_body, path[1:])
            elif len(path) == 1:
                expression = _hcl_children(node, "expression")
                literal = None
                if len(expression) == 1 and len(expression[0].named_children) == 1:
                    value = expression[0].named_children[0]
                    if value.type == "literal_value":
                        token = value.named_children[0]
                        literal = token.text.decode() if token.type == "bool_lit" else _hcl_label(token)
                yield Field(node.start_point.row + 1, literal)


def _terraform(path, content):
    from tree_sitter import Language, Parser
    import tree_sitter_hcl

    root = Parser(Language(tree_sitter_hcl.language())).parse(content.encode()).root_node
    if root.has_error:
        return [], "parse_error"
    rows = []
    for body in _hcl_children(root, "body"):
        for block in _hcl_children(body, "block"):
            labels = [node for node in block.named_children if node.type in {"identifier", "string_lit"}]
            if len(labels) != 3 or _hcl_label(labels[0]) != "resource":
                continue
            kind = _hcl_label(labels[1])
            if kind not in TYPES or not kind.startswith("aws_"):
                continue
            bodies = _hcl_children(block, "body")
            props = bodies[0] if bodies else None
            fields = {key: list(_hcl_field(props, PROPERTIES[key][0].split("."))) for key in FIELDS[kind]}
            rows.extend(_findings(path, kind, _hcl_label(labels[2]), block.start_point.row + 1, fields))
    return rows, "parsed"


def _mapping(node):
    from yaml.nodes import MappingNode, ScalarNode

    if not isinstance(node, MappingNode) or node.tag != "tag:yaml.org,2002:map":
        return {}
    result = {}
    for key, value in node.value:
        if isinstance(key, ScalarNode):
            if key.value in result:
                raise ValueError("duplicate mapping key")
            result[key.value] = (key.start_mark.line + 1, value)
    return result


def _yaml_scalar(node):
    from yaml.nodes import ScalarNode

    if isinstance(node, ScalarNode) and node.tag == "tag:yaml.org,2002:str":
        return _safe_literal(node.value)
    if isinstance(node, ScalarNode) and node.tag == "tag:yaml.org,2002:bool":
        return node.value.lower()
    return None


def _mapping_field(node, path):
    from yaml.nodes import SequenceNode

    mapping = _mapping(node)
    if node is not None and (node.tag.startswith("!") or any(k == "Ref" or k.startswith("Fn::") for k in mapping)):
        yield Field(node.start_mark.line + 1, None, indirect=True)
        return
    entry = mapping.get(path[0])
    if entry is None:
        return
    line, value = entry
    if len(path) == 1:
        yield Field(line, _yaml_scalar(value))
    else:
        for child in value.value if isinstance(value, SequenceNode) else [value]:
            yield from _mapping_field(child, path[1:])


def _items(node):
    from yaml.nodes import SequenceNode

    return node.value if isinstance(node, SequenceNode) else [node]


def _mapping_resources(document, tf_json):
    if tf_json:
        # Terraform JSON represents repeated blocks with arrays and singleton
        # blocks with objects. Resource and name label maps can use either form.
        for group in _items(document):
            for kind, (_, names) in _mapping(group).items():
                if kind in TYPES and kind.startswith("aws_"):
                    for labels in _items(names):
                        for name, (line, value) in _mapping(labels).items():
                            for props in _items(value):
                                yield kind, name, line, props
    else:
        for name, (line, resource) in _mapping(document).items():
            body = _mapping(resource)
            if "Type" in body:
                kind = _yaml_scalar(body["Type"][1])
                if kind in TYPES and kind.startswith("AWS::"):
                    yield kind, name, line, body.get("Properties", (line, None))[1]


def _structured(path, content, tf_json):
    import yaml

    # Parse node locations and custom CFN tags without constructing their values.
    # CloudFormation does not support YAML aliases. Reject rather than reusing an
    # anchor's location or following recursive/expanding alias graphs.
    try:
        is_json = path.lower().endswith(".json")
        if is_json:
            json.loads(content)
        loader = getattr(yaml, "CSafeLoader", yaml.SafeLoader)
        if not is_json and any(isinstance(token, (yaml.AliasToken, yaml.AnchorToken)) for token in yaml.scan(content, Loader=loader)):
            return [], "unsupported"
        root = _mapping(yaml.compose(content, Loader=loader))
        entry = root.get("resource" if tf_json else "Resources")
        if not entry:
            return [], "parsed"
        rows = []
        for kind, name, line, props in _mapping_resources(entry[1], tf_json):
            fields = {key: list(_mapping_field(props, PROPERTIES[key][int(not tf_json)].split("."))) for key in FIELDS[kind]}
            rows.extend(_findings(path, kind, name, line, fields))
        return rows, "parsed"
    except (yaml.YAMLError, ValueError, RecursionError):
        return [], "parse_error"


def scan_aws_iac(path, content):
    """Return source-located AWS rows and a coverage status for eligible files."""
    name = path.lower()
    if name.endswith((".tf", ".tf.json")):
        if not any(t in content for t in TYPES if t.startswith("aws_")):
            return [], None
    elif name.endswith((".yml", ".yaml", ".json", ".template", ".cfn")):
        if not any(t in content for t in TYPES if t.startswith("AWS::")):
            return [], None
    else:
        return [], None
    try:
        if name.endswith(".tf"):
            return _terraform(path, content)
        return _structured(path, content, name.endswith(".tf.json"))
    except ModuleNotFoundError as exc:
        if exc.name in {"yaml", "tree_sitter_hcl", "tree_sitter"}:
            return [], "missing_dependency"
        raise
