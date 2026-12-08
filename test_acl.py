import unittest
from app import synthesize, analyze, EXAMPLES
class TestACL(unittest.TestCase):
    def test_examples(self):
        for name, policy in EXAMPLES.items():
            with self.subTest(name=name):
                expected=[] if name=='No overlap' else [name]
                self.assertEqual([x['type'] for x in analyze(synthesize(policy))],expected)
    def test_invalid(self):
        with self.assertRaises(ValueError): synthesize('allow tcp from 999.0.0.1 to 198.51.100.1 port 80')
        with self.assertRaises(ValueError): synthesize('allow tcp from 192.0.2.1 to 198.51.100.1 port 99999')
if __name__=='__main__': unittest.main()
