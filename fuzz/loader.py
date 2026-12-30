"""Load hyphenated catalog scripts as importable modules for fuzz harnesses."""
from __future__ import annotations

import pathlib
import sys
import types

import atheris


def load_module(name: str, path: pathlib.Path) -> types.ModuleType:
    source = path.read_text(encoding="utf-8")
    code = compile(source, str(path), "exec")
    instrumented = atheris.patch_code(code, True, True)
    module = types.ModuleType(name)
    module.__file__ = str(path)
    module.__name__ = name
    sys.modules[name] = module
    exec(instrumented, module.__dict__)
    return module
