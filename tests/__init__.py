"""Offline suite. All scanner doubles and remote responses are synthetic."""

import sys
from pathlib import Path

SKILL = Path(__file__).resolve().parents[1] / "skills/weightcheck"
sys.path.insert(0, str(SKILL / "scripts"))
