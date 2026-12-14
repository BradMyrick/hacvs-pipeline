"""The stdlib tools under tools/ are scripts, not a package. Gates that need one
of them load it by path, through here, so there is a single loader."""
from __future__ import annotations

import importlib.util

from . import spec

_TOOLS = spec.REPO_ROOT / "tools"


def load(name: str):
    """Load tools/<name>/<name>.py and return its module."""
    path = _TOOLS / name / f"{name.replace('-', '_')}.py"
    if not path.is_file():
        raise FileNotFoundError(f"pipeline tool not found: {path}")
    module_spec = importlib.util.spec_from_file_location(f"hacvsp_tool_{name.replace('-', '_')}", path)
    module = importlib.util.module_from_spec(module_spec)
    module_spec.loader.exec_module(module)
    return module
