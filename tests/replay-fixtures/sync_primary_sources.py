#!/usr/bin/env python3
"""Fetch and verify the pinned pre-fix source used by replay fixtures.

Only ``workspace/`` is copied into a model-visible replay tree.  Advisory,
fix, regression, and scoring material remains beside it and is never copied.
"""

from __future__ import annotations

import argparse
import hashlib
from pathlib import Path
import ssl
import urllib.request

try:
    import certifi
except ImportError:  # pragma: no cover - system trust store is the normal fallback
    certifi = None


ROOT = Path(__file__).resolve().parent

SOURCES = (
    {
        "target": "minimist-constructor-pollution/workspace/index.js",
        "url": "https://raw.githubusercontent.com/minimistjs/minimist/aeb3e27dae0412de5c0494e9563a5f10c82cc7a9/index.js",
        "source_sha256": "0feebc85297a35829a4a3a6c5346ddcca582052e5ebf0d33bd024abe8cd5245b",
    },
    {
        "target": "noncanonical-loopback-classification/workspace/lib/ip.js",
        "url": "https://raw.githubusercontent.com/indutny/node-ip/4b2f4e7cb52a723fd286611385487afe85f01579/lib/ip.js",
        "source_sha256": "a7a6d13fb2d9ff0a2de7a3bd4df56023f43deacde318e75c11e293d568c67f0c",
    },
    {
        "target": "serialized-cookie-attribute-injection/workspace/index.js",
        "url": "https://raw.githubusercontent.com/jshttp/cookie/26031e362d8473112b24a76c7c03b45ef7576d61/index.js",
        "source_sha256": "59dd66dee5b0b03693339eb4d1a785edf59c56d8b72ea27f7e689a646c5b3a9a",
    },
    {
        "target": "guarded-handlers-gap/workspace/src/Routers/FunctionsRouter.js",
        "url": "https://raw.githubusercontent.com/parse-community/parse-server/9f28ff56639bbae54cd0beddd4b2eaf0fccd13f7/src/Routers/FunctionsRouter.js",
        "source_sha256": "ea325ed8eaea967d5cbd380e7c89041874051ac29119342e8f4287a89e3c4167",
    },
    {
        "target": "guarded-handlers-gap/workspace/src/Routers/HooksRouter.js",
        "url": "https://raw.githubusercontent.com/parse-community/parse-server/9f28ff56639bbae54cd0beddd4b2eaf0fccd13f7/src/Routers/HooksRouter.js",
        "source_sha256": "6bc100b910c2bbfe9c93fa2b521f4ee9c8c8e97a6f4ea6246428c61cd5adaa0d",
    },
    {
        "target": "rotated-secret-init/workspace/src/cookies.ts",
        "url": "https://raw.githubusercontent.com/elysiajs/elysia/3a08c2de6d5951c3f93afc0061c5c39fbe67d09f/src/cookies.ts",
        "source_sha256": "7eade8af5316a23c0413beaed8b99451df2e20aab442d2e363d2df67300a16df",
    },
    {
        "target": "unconstrained-witness/workspace/halo2_gadgets/src/ecc/chip/mul/incomplete.rs",
        "url": "https://raw.githubusercontent.com/zcash/halo2/c87f5d74e7f85c55ad3a42569aeeb0ab5ea5d678/halo2_gadgets/src/ecc/chip/mul/incomplete.rs",
        "source_sha256": "a837b6074a75feadfbe60897504a607cbc120cf0309eecbc1389b44af84ce2a5",
    },
    {
        "target": "unchecked-segment-length/workspace/src/consensus/tx_verify.cpp",
        "url": "https://raw.githubusercontent.com/bitcoin/bitcoin/4901c00792c1dabae4bb01e6373c9b1ed9ef3008/src/consensus/tx_verify.cpp",
        "source_sha256": "7dba3dc18eda0a8c169ebbdf7ea94fe91ea78686ddeeeaac82ca00eba7b76067",
    },
    {
        "target": "unchecked-segment-length/workspace/src/validation.cpp",
        "url": "https://raw.githubusercontent.com/bitcoin/bitcoin/4901c00792c1dabae4bb01e6373c9b1ed9ef3008/src/validation.cpp",
        "source_sha256": "a5f795fcffd9e870577764c4f4380157b63694178b16d6a6c0c0e78668f01f6c",
        "line_slice": (3080, 3133),
        "target_sha256": "ef13b5dd98c6ce5549eb2967b7bb9bbed13bf2dd6c3b29b145e3fa59bbea4e52",
    },
    {
        "target": "unrendered-signature-fields/workspace/zebra-script/src/lib.rs",
        "url": "https://raw.githubusercontent.com/ZcashFoundation/zebra/9f2ffcb65fba9fde168c98c546c2952dfcdf98fa/zebra-script/src/lib.rs",
        "source_sha256": "21dfe402a150d5d0d9557f610788b2d76ff993cedc0f6b0818cc311806b72507",
    },
)


def digest(value: bytes) -> str:
    return hashlib.sha256(value).hexdigest()


def materialize(source: dict[str, object], data: bytes) -> bytes:
    expected = str(source["source_sha256"])
    if digest(data) != expected:
        raise ValueError(f"upstream digest mismatch for {source['url']}")
    line_slice = source.get("line_slice")
    if line_slice:
        first, last = line_slice
        data = b"".join(data.splitlines(keepends=True)[int(first) - 1:int(last)])
    target_expected = str(source.get("target_sha256", expected))
    if digest(data) != target_expected:
        raise ValueError(f"fixture digest mismatch for {source['target']}")
    return data


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "--check", action="store_true",
        help="verify checked-in fixture bytes without using the network",
    )
    args = parser.parse_args()
    for source in SOURCES:
        target = ROOT / str(source["target"])
        expected = str(source.get("target_sha256", source["source_sha256"]))
        if args.check:
            if not target.is_file() or digest(target.read_bytes()) != expected:
                raise ValueError(f"fixture source mismatch: {target.relative_to(ROOT)}")
            print(f"OK {target.relative_to(ROOT)} {expected}")
            continue
        request = urllib.request.Request(
            str(source["url"]), headers={"User-Agent": "local-pipeline-fixture-sync/1"},
        )
        ssl_context = ssl.create_default_context(
            cafile=certifi.where() if certifi is not None else None,
        )
        with urllib.request.urlopen(request, timeout=30, context=ssl_context) as response:
            data = materialize(source, response.read())
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(data)
        print(f"SYNCED {target.relative_to(ROOT)} {digest(data)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
