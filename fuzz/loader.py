"""Load hyphenated catalog scripts as importable modules for fuzz harnesses."""
from __future__ import annotations

# Import the standard-library modules used by the dynamically loaded catalog
# scripts so PyInstaller includes them in the frozen ClusterFuzzLite binaries.
import argparse as _argparse
import base64 as _base64
import collections as _collections
import concurrent.futures as _concurrent_futures
import dataclasses as _dataclasses
import datetime as _datetime
import hashlib as _hashlib
import html as _html
import json as _json
import os as _os
import pathlib
import re as _re
import struct as _struct
import sys
import tempfile as _tempfile
import time as _time
import types
import typing as _typing
import unittest.mock as _unittest_mock
import urllib.error as _urllib_error
import urllib.parse as _urllib_parse
import urllib.request as _urllib_request
import zlib as _zlib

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
