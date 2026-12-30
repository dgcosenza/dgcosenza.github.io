#!/bin/bash -eu
# Package each Atheris harness as a ClusterFuzzLite / libFuzzer target.
# This repository is pure Python, so the sanitizer LD_PRELOAD line is omitted.

DATA_ARGS=(
  --add-data "$SRC/catalog/scripts/build-catalog.py:scripts"
  --add-data "$SRC/catalog/scripts/registry-cleanup.py:scripts"
  --add-data "$SRC/catalog/scripts/self-heal-ci.py:scripts"
  --add-data "$SRC/catalog/.github/scripts/verify-catalog.py:.github/scripts"
  --add-data "$SRC/catalog/.github/scripts/public-check.sh:.github/scripts"
  --add-data "$SRC/catalog/fuzz/loader.py:fuzz"
)

if [ -d "$SRC/catalog/fuzz/seeds" ]; then
  python3 - "$SRC/catalog/fuzz/seeds" "$WORK/seed_corpus.zip" <<'PY'
import pathlib, sys, zipfile
src, dest = pathlib.Path(sys.argv[1]), pathlib.Path(sys.argv[2])
with zipfile.ZipFile(dest, "w", compression=zipfile.ZIP_DEFLATED) as zf:
    for path in sorted(src.iterdir()):
        if path.is_file():
            zf.write(path, path.name)
PY
fi

for fuzzer in $(find "$SRC" -name '*_fuzzer.py'); do
  fuzzer_basename=$(basename -s .py "$fuzzer")
  fuzzer_package="${fuzzer_basename}.pkg"

  if [ -f "$WORK/seed_corpus.zip" ]; then
    cp "$WORK/seed_corpus.zip" "$OUT/${fuzzer_basename}_seed_corpus.zip"
  fi


  pyinstaller --distpath "$OUT" --onefile --name "$fuzzer_package" \
    --paths "$SRC/catalog/fuzz" \
    --hidden-import atheris \
    --hidden-import loader \
    --hidden-import argparse \
    --hidden-import base64 \
    --hidden-import collections \
    --hidden-import concurrent.futures \
    --hidden-import dataclasses \
    --hidden-import datetime \
    --hidden-import hashlib \
    --hidden-import html \
    --hidden-import json \
    --hidden-import pathlib \
    --hidden-import re \
    --hidden-import struct \
    --hidden-import tempfile \
    --hidden-import time \
    --hidden-import typing \
    --hidden-import unittest.mock \
    --hidden-import urllib.error \
    --hidden-import urllib.parse \
    --hidden-import urllib.request \
    --hidden-import zlib \
    --collect-submodules urllib \
    "${DATA_ARGS[@]}" \
    "$fuzzer"

  echo "#!/bin/sh
# LLVMFuzzerTestOneInput for fuzzer detection.
this_dir=\$(dirname \"\$0\")
\$this_dir/$fuzzer_package \$@" > "$OUT/$fuzzer_basename"
  chmod +x "$OUT/$fuzzer_basename"
done
