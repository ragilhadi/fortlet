import os
import sys

SCRIPTS_DIR = os.path.join(os.path.dirname(__file__), "..", "..", "scripts")
if SCRIPTS_DIR not in sys.path:
    sys.path.insert(0, os.path.abspath(SCRIPTS_DIR))

import fortlet_config as fc  # noqa: E402

import pytest  # isort: skip
