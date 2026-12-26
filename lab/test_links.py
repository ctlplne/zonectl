"""Exercise the two layouts an operator can read without a network."""
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'packaging'))
import links


class DocumentLinks(unittest.TestCase):
    def test_exercise_recovery_guide(self):
        exercise = 'lab/EXERCISE.md'
        guide = 'internal/stack/files/README.txt'
        source = (ROOT / exercise).read_bytes()
        self.assertIn(b'](../internal/stack/files/README.txt)', source)
        docs = links.packaged(ROOT)
        self.assertIn(b'](../stack/README.txt)', docs[exercise])
        self.assertEqual(docs['stack/README.txt'], (ROOT / guide).read_bytes())
        self.assertEqual(links.broken(docs), [])
        del docs['stack/README.txt']
        self.assertIn('lab/EXERCISE.md links to ../stack/README.txt', links.broken(docs))
