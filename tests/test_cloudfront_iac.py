"""CloudFront viewer policy and certificate inventory semantics."""
import importlib.util
import sys
import tempfile
import unittest
from pathlib import Path

SCRIPTS = Path(__file__).resolve().parents[1] / ".agents/skills/migrate-post-quantum/scripts"
sys.path.insert(0, str(SCRIPTS))
from cloudfront_iac import classify_cloudfront
from inventory import inventory


class CloudFrontViewerSettings(unittest.TestCase):
    def test_known_policy_reports_only_the_configured_floor(self):
        for configured in ("TLSv1.2_2021", "TLSv1.2_2025", "TLSv1.3_2025"):
            with self.subTest(configured=configured):
                self.assertEqual(classify_cloudfront("minimum_protocol_version", configured),
                                 ("protocol_floor_only", configured))

    def test_unknown_literals_are_redacted_and_expressions_are_unresolved(self):
        self.assertEqual(classify_cloudfront("minimum_protocol_version", "TLS-future"),
                         ("unclassified_policy", None))
        self.assertEqual(classify_cloudfront("minimum_protocol_version", None),
                         ("unresolved", None))

    def test_certificate_attachment_discloses_neither_id_nor_algorithm(self):
        for field in ("acm_certificate_arn", "iam_certificate_id"):
            for value in ("private-identifier", None):
                with self.subTest(field=field, value=value):
                    self.assertEqual(classify_cloudfront(field, value),
                                     ("certificate_reference", None))


class CloudFrontResourceScope(unittest.TestCase):
    def scan(self, filename, content):
        with tempfile.TemporaryDirectory() as temp:
            (Path(temp) / filename).write_text(content, encoding="utf-8")
            return [r for r in inventory(temp)["findings"] if "aws_iac" in r]

    @unittest.skipUnless(importlib.util.find_spec("yaml"), "PyYAML is optional")
    def test_cfn_viewer_floor_and_origin_configuration_are_separate(self):
        content = """Resources:
  Site:
    Type: AWS::CloudFront::Distribution
    Metadata:
      MinimumProtocolVersion: TLSv1.3_2025
    Properties:
      DistributionConfig:
        ViewerCertificate:
          AcmCertificateArn: !Ref Certificate
          MinimumProtocolVersion: TLSv1.2_2025
        Origins:
          - CustomOriginConfig:
              OriginSSLProtocols: [TLSv1.2]
"""
        rows = self.scan("stack.yaml", content)
        serialized = [(r["line"], r["aws_iac"]["classification"]) for r in rows]
        self.assertIn((9, "certificate_reference"), serialized)
        self.assertIn((10, "protocol_floor_only"), serialized)
        self.assertEqual([r["aws_iac"]["value"] for r in rows
                          if r["aws_iac"]["classification"] == "protocol_floor_only"], ["TLSv1.2_2025"])

    @unittest.skipUnless(importlib.util.find_spec("tree_sitter_hcl"), "Terraform parser is optional")
    def test_terraform_viewer_policy_variable_preserves_uncertainty(self):
        content = """resource "aws_cloudfront_distribution" "site" {
  viewer_certificate {
    acm_certificate_arn      = var.acm_certificate
    minimum_protocol_version = var.viewer_minimum
  }
  origin {
    custom_origin_config {
      origin_ssl_protocols = ["TLSv1.2"]
    }
  }
}
"""
        rows = self.scan("main.tf", content)
        self.assertIn((4, "unresolved"), [(r["line"], r["aws_iac"]["classification"]) for r in rows])
        self.assertFalse(any(r["aws_iac"].get("value") == "TLSv1.2" for r in rows))

    @unittest.skipUnless(importlib.util.find_spec("yaml"), "PyYAML is optional")
    def test_cfn_default_certificate_overrides_configured_minimum(self):
        content = """Resources:
  Site:
    Type: AWS::CloudFront::Distribution
    Properties:
      DistributionConfig:
        ViewerCertificate:
          CloudFrontDefaultCertificate: true
          MinimumProtocolVersion: TLSv1.3_2025
"""
        rows = self.scan("stack.yaml", content)
        policy, = [r for r in rows if r["rule"] == "aws_cloudfront_viewer_policy"]
        self.assertEqual((policy["line"], policy["aws_iac"]["classification"]),
                         (7, "service_default_viewer_policy"))
        self.assertNotIn("value", policy["aws_iac"])

    @unittest.skipUnless(importlib.util.find_spec("tree_sitter_hcl"), "Terraform parser is optional")
    def test_terraform_certificate_selection_can_use_boolean_or_expression(self):
        content = """resource "aws_cloudfront_distribution" "site" {
  viewer_certificate {
    cloudfront_default_certificate = DEFAULT
    minimum_protocol_version = "TLSv1.3_2025"
  }
}
"""
        for expr, classification in (("true", "service_default_viewer_policy"),
                                     ("false", "protocol_floor_only"),
                                     ("var.use_default_cert", "unresolved")):
            with self.subTest(expr=expr):
                rows = self.scan("edge.tf", content.replace("DEFAULT", expr))
                policy, = [r for r in rows if r["rule"] == "aws_cloudfront_viewer_policy"]
                self.assertEqual(policy["aws_iac"]["classification"], classification)
