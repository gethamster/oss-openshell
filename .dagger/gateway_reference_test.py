"""Regression for a successful registry push returning its tagged digest."""
import importlib.util
from pathlib import Path
import sys
from types import SimpleNamespace
import unittest
from unittest.mock import patch

spec = importlib.util.spec_from_file_location(
    'gateway_image_publication', Path(__file__).parent / 'src/openshell_build/gateway_image.py')
module = importlib.util.module_from_spec(spec)
with patch.dict(sys.modules, {'dagger': SimpleNamespace(dag=None)}):
    spec.loader.exec_module(module)


class ImmutableReferenceTest(unittest.TestCase):
    destination = 'us-central1-docker.pkg.dev/oss-foundry/oss-releases/openshell-gateway'
    tag = '450a407533af60456824cc59fae7bf5aa2858422-amd64-' + '2' * 64
    digest = '@sha256:' + '6' * 64

    def test_accepts_actual_tagged_and_untagged_registry_forms(self):
        expected = self.destination + self.digest
        for reference in (expected, self.destination + ':' + self.tag + self.digest):
            with self.subTest(reference=reference):
                self.assertEqual(module.immutable_reference(self.destination, self.tag, reference), expected)

    def test_rejects_changed_destination_tag_or_missing_digest(self):
        for reference in (self.destination + ':other' + self.digest,
                          self.destination + ':' + self.tag,
                          'evil.example/image' + self.digest):
            with self.subTest(reference=reference), self.assertRaises(ValueError):
                module.immutable_reference(self.destination, self.tag, reference)


if __name__ == '__main__':
    unittest.main()
