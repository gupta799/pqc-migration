"""Classify the declared viewer certificate settings of a CloudFront distribution."""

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
