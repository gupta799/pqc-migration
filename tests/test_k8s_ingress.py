"""Rendered Kubernetes AWS ALB configuration inventory tests."""
import importlib.util
import json
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

SCRIPTS = Path(__file__).resolve().parents[1] / ".agents/skills/migrate-post-quantum/scripts"
sys.path.insert(0, str(SCRIPTS))
from k8s_ingress import scan_k8s_ingress

INGRESS = """apiVersion: networking.k8s.io/v1
kind: Ingress
metadata:
  name: storefront
  namespace: shop
  annotations:
    alb.ingress.kubernetes.io/listen-ports: '[{"HTTPS":443}]'
spec:
  ingressClassName: alb
"""


@unittest.skipUnless(importlib.util.find_spec("yaml"), "requires PyYAML")
class KubernetesIngressInventory(unittest.TestCase):
    def scan(self, text):
        rows, state = scan_k8s_ingress("deploy.yaml", text)
        self.assertEqual(state, "parsed")
        return rows

    def test_listener_default_explicit_and_unrelated_resources(self):
        inherited, = self.scan(INGRESS)
        self.assertEqual(inherited["status"], "implicit")
        self.assertEqual(inherited["line"], 7)
        self.assertEqual(inherited["aws_iac"]["resource"], "shop/storefront")
        self.assertNotIn("value", inherited["aws_iac"])
        self.assertEqual(self.scan(INGRESS.replace("HTTPS", "HTTP")), [])
        self.assertEqual(self.scan(INGRESS.replace("kind: Ingress", "kind: List")), [])
        explicit = INGRESS.replace("spec:", "    alb.ingress.kubernetes.io/ssl-policy: ELBSecurityPolicy-2016-08\nspec:")
        row, = self.scan(explicit)
        self.assertEqual((row["line"], row["status"], row["aws_iac"]["classification"]),
                         (8, "declared", "classical_policy"))

    def test_class_override_and_certificate_values_stay_private(self):
        class_params = """apiVersion: elbv2.k8s.aws/v1beta1
kind: IngressClassParams
metadata: {name: edge}
spec:
  sslPolicy: ELBSecurityPolicy-2016-08
  certificateArn: [arn:private-example]
"""
        rows = self.scan(INGRESS + "---\n" + class_params)
        self.assertEqual([r["rule"] for r in rows], [
            "aws_ingress_tls_policy", "aws_ingress_tls_policy", "aws_ingress_certificate_reference"])
        self.assertEqual(rows[1]["aws_iac"]["control"], "ingress_class_parameters")
        self.assertEqual(rows[1]["aws_iac"]["resource"], "edge")
        self.assertNotIn("arn:private-example", json.dumps(rows))

    def test_strings_are_not_kubernetes_resources_and_dynamic_values_stay_unresolved(self):
        self.assertEqual(self.scan("apiVersion: v1\nkind: ConfigMap\ndata:\n  example: |\n" +
                                   "".join("    " + x + "\n" for x in INGRESS.splitlines())), [])
        modified = INGRESS.replace("spec:", '    alb.ingress.kubernetes.io/ssl-policy: "${EDGE_POLICY}"\nspec:')
        row, = self.scan(modified)
        self.assertEqual(row["status"], "unresolved")
        self.assertNotIn("EDGE_POLICY", json.dumps(row))

    def test_unresolved_listener_ports_and_unrendered_helm(self):
        dynamic = INGRESS.replace('[{"HTTPS":443}]', '${LISTENER_PORTS}')
        row, = self.scan(dynamic)
        self.assertEqual((row["rule"], row["status"]), ("aws_ingress_listener_protocol", "unresolved"))
        self.assertNotIn("LISTENER_PORTS", json.dumps(row))
        helm = "{{- if .Values.ingress.enabled }}\n" + INGRESS + "{{- end }}\n"
        self.assertEqual(scan_k8s_ingress("chart/templates/ingress.yaml", helm), ([], "unsupported"))

    def test_service_and_custom_resource_names_do_not_imply_aws_ingress(self):
        self.assertEqual(self.scan(INGRESS.replace("apiVersion: networking.k8s.io/v1", "apiVersion: example.com/v1")), [])
        self.assertEqual(self.scan(INGRESS.replace("kind: Ingress", "kind: IngressList")), [])
        unmanaged = INGRESS.replace("alb.ingress.kubernetes.io/listen-ports", "custom/listen-ports")
        self.assertEqual(self.scan(unmanaged.replace("ingressClassName: alb", "ingressClassName: nginx")), [])

    def test_unavailable_parser_ambiguous_mappings_and_lists(self):
        with patch.dict(sys.modules, {"yaml": None}):
            self.assertEqual(scan_k8s_ingress("x.yml", INGRESS), ([], "missing_dependency"))
        duplicate = INGRESS.replace("spec:", "    alb.ingress.kubernetes.io/listen-ports: '[]'\nspec:")
        self.assertEqual(scan_k8s_ingress("x.yml", duplicate), ([], "parse_error"))
        import yaml
        doc = {"apiVersion": "v1", "kind": "List", "items": [yaml.safe_load(INGRESS)]}
        self.assertEqual(len(self.scan(json.dumps(doc))), 1)
