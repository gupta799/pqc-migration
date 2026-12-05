"""Exercise the portable CLI on cloud infrastructure fixtures and negative controls."""
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

SCRIPTS = Path(__file__).resolve().parents[1] / ".agents/skills/migrate-post-quantum/scripts"
HAS_HCL = importlib.util.find_spec("tree_sitter_hcl") and importlib.util.find_spec("tree_sitter")
HAS_YAML = importlib.util.find_spec("yaml")


class AwsIac(unittest.TestCase):
    def scan(self, name, text, *, code=0, without_extras=False):
        with tempfile.TemporaryDirectory() as work:
            (Path(work) / name).write_text(text)
            opts = ["-S"] if without_extras else []
            env = dict(os.environ)
            if without_extras:
                env.pop("PYTHONPATH", None)
            cmd = [sys.executable, *opts, str(SCRIPTS / "inventory.py"), work, "--require-aws-iac"]
            result = subprocess.run(cmd, capture_output=True, text=True, env=env, timeout=30)
            self.assertEqual(result.returncode, code, result.stdout + result.stderr)
            report = json.loads(result.stdout)
            return report, [(r["line"], r["status"], r["aws_iac"]) for r in report["findings"] if "aws_iac" in r]

    @unittest.skipUnless(HAS_HCL, "Terraform parser is optional")
    def test_hcl_namespaces_and_literal_vs_dynamic(self):
        text = '''resource "aws_kms_key" "signer" {
  tags = { customer_master_key_spec = "ML_DSA_65" }
  key_usage = "SIGN_VERIFY"
  customer_master_key_spec = "RSA_4096"
}
locals {
  customer_master_key_spec = "RSA_3072"
}
resource "aws_kms_key" "dynamic" { customer_master_key_spec = var.key_spec }
data "aws_kms_key" "existing" { key_id = "sensitive-account-id" }
resource "aws_kms_key" "symmetric" { customer_master_key_spec = "SYMMETRIC_DEFAULT" }
resource "aws_lb_listener" "plain" { protocol = "HTTP" }
resource "aws_lb_listener" "edge" {
  protocol = "TLS"
  ssl_policy = "ELBSecurityPolicy-TLS-1-2-2017-01"
  certificate_arn = "sensitive-account-id"
}
'''
        report, rows = self.scan("main.tf", text)
        self.assertEqual(len(rows), 5)
        self.assertNotIn("sensitive-account-id", json.dumps(report))
        first = rows[0][2]
        self.assertEqual((rows[0][:2], first["resource"], first["value"], first["key_usage"]),
                         ((4, "declared"), "signer", "RSA_4096", "SIGN_VERIFY"))
        self.assertEqual([(line, r["classification"]) for line, _, r in rows],
                         [(4, "classical_asymmetric"), (9, "unresolved"), (11, "symmetric"),
                          (15, "classical_policy"), (16, "certificate_reference")])

    @unittest.skipUnless(HAS_HCL, "Terraform parser is optional")
    def test_heredoc_comments_and_nested_multiline_ternary(self):
        code = '''locals {
  label = (
    endswith(var.site, "region")
    ? "first"
    : "second"
  )
  decoy = <<EOT
resource "aws_lb_listener" "fake" { ssl_policy = "ELBSecurityPolicy-2016-08" }
EOT
}
/* resource "aws_kms_key" "fake" { customer_master_key_spec = "RSA_4096" } */
resource "aws_kms_key" "sign" { customer_master_key_spec = "ML_DSA_65" }
'''
        _, rows = self.scan("main.tf", code)
        self.assertEqual([(r["classification"], r["value"]) for _, _, r in rows], [("pq_asymmetric", "ML_DSA_65")])

    @unittest.skipUnless(HAS_YAML, "PyYAML is optional")
    def test_cfn_yaml_handles_scopes_intrinsics_defaults_and_future_names(self):
        code = '''Parameters:
  Kind:
    Default: RSA_4096
Resources:
  Conditional:
    Type: AWS::KMS::Key
    Properties:
      KeySpec: !Ref Kind
  Managed:
    Type: AWS::KMS::Key
    Metadata: {KeySpec: RSA_4096}
  Confidential:
    Type: AWS::KMS::Key
    Properties: {KeySpec: ML_KEM_768, KeyUsage: ENCAPSULATE_DECAPSULATE}
  Front:
    Type: AWS::ElasticLoadBalancingV2::Listener
    Properties:
      Protocol: HTTPS
      SslPolicy: ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09
  Unknown:
    Type: AWS::ElasticLoadBalancingV2::Listener
    Properties: {Protocol: HTTPS, SslPolicy: ELBSecurityPolicy-Unknown-PQ}
  Bucket:
    Type: AWS::S3::Bucket
    Properties:
      BucketEncryption:
        ServerSideEncryptionConfiguration:
          - ServerSideEncryptionByDefault:
              SSEAlgorithm: aws:kms
              KMSMasterKeyID: !Ref PrivateKeyName
'''
        report, rows = self.scan("stack.template", code)
        self.assertEqual([(line, status, r["classification"]) for line, status, r in rows],
                         [(8, "unresolved", "unresolved"), (9, "implicit", "provider_default"),
                          (14, "declared", "pq_asymmetric"), (19, "declared", "pq_capable_policy"),
                          (22, "declared", "unclassified_policy"), (30, "declared", "custody_reference")])
        self.assertEqual(rows[2][2]["key_usage"], "ENCAPSULATE_DECAPSULATE")
        self.assertNotIn("PrivateKeyName", json.dumps(report))
        self.assertNotIn("ELBSecurityPolicy-Unknown-PQ", json.dumps(report))

    @unittest.skipUnless(HAS_YAML, "PyYAML is optional")
    def test_compact_cfn_and_terraform_json(self):
        stack = {"Resources": {"K": {"Type": "AWS::KMS::Key", "Properties": {"KeySpec": {"Ref": "P"}}},
                               "L": {"Type": "AWS::ElasticLoadBalancingV2::Listener", "Properties": {"Protocol": "HTTPS"}}}}
        _, rows = self.scan("stack.json", json.dumps(stack))
        self.assertEqual([(line, r["resource"], r["classification"]) for line, _, r in rows],
                         [(1, "K", "unresolved"), (1, "L", "provider_default")])
        tf = {"resource": [{"aws_kms_key": {"a": {"customer_master_key_spec": "RSA_3072"}}},
                           {"aws_kms_key": {"b": {"customer_master_key_spec": "${var.spec}"}}}]}
        _, rows = self.scan("main.tf.json", json.dumps(tf))
        self.assertEqual([r["classification"] for _, _, r in rows], ["classical_asymmetric", "unresolved"])

    @unittest.skipUnless(HAS_YAML, "PyYAML is optional")
    def test_yaml_rejects_duplicate_fields_and_aliases(self):
        base = "Resources:\n  K:\n    Type: AWS::KMS::Key\n    Properties:\n"
        for extra, reason in [("      KeySpec: RSA_2048\n      KeySpec: RSA_4096\n", "parse_error"),
                              ("      KeySpec: &a RSA_2048\n      Other: *a\n", "unsupported")]:
            report, rows = self.scan("a.yaml", base + extra, code=2)
            self.assertFalse(rows)
            self.assertEqual(report["aws_iac_gaps"], [{"path": "a.yaml", "scanner": "aws_iac", "reason": reason}])

    def test_missing_optional_parsers_preserve_lexical_report_with_gap(self):
        report, rows = self.scan("main.tf", 'resource "aws_kms_key" "k" {}', code=2, without_extras=True)
        self.assertFalse(rows)
        self.assertEqual(report["coverage"]["aws_iac_missing_dependency"], 1)
        self.assertTrue(any(r["rule"] == "provider_or_managed" for r in report["findings"]))
