# SPDX-License-Identifier: Apache-2.0
"""Isolated proof output below verify.sh's locked workspace, including on Python 3.10."""
from contextlib import ExitStack
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

import prove


class ProofCase(unittest.TestCase):
    def setUp(self):
        self.resources = ExitStack()
        self.addCleanup(self.resources.close)
        directory = self.resources.enter_context(TemporaryDirectory(dir=".work"))
        self.resources.enter_context(patch.object(prove, "WORK", Path(directory)))
