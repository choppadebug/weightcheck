"""Opt in with manually approved scanners only."""

import os
import unittest

from weightcheck_core import trust

from tests.qualification import qualify


@unittest.skipUnless(os.environ.get("WEIGHTCHECK_LIVE") == "1", "requires user-approved scanners")
class Live(unittest.TestCase):
    def test_registered_tools(self):
        names = {k for k, v in trust.read().items() if v["enabled"]}
        self.assertTrue(names, "No approved scanners")
        qualify(names)
