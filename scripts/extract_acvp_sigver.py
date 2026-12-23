#!/usr/bin/env python3
"""Extract the pure-mode (external interface) vectors for the enforcer's P2QH
schemes from NIST's ACVP sigVer files, or with --siggen its sigGen files.

Usage:
    extract_acvp_sigver.py ML-DSA-sigVer-FIPS204/internalProjection.json \
        SLH-DSA-sigVer-FIPS205/internalProjection.json OUTPUT.json
    extract_acvp_sigver.py --siggen ML-DSA-sigGen-FIPS204/internalProjection.json \
        SLH-DSA-sigGen-FIPS205/internalProjection.json OUTPUT.json

The inputs live in https://github.com/usnistgov/ACVP-Server under
gen-val/json-files/. Only the groups exercised through the public (pure,
non-prehash) API are kept, for ML-DSA-44, ML-DSA-65, ML-DSA-87,
SLH-DSA-SHA2-128s, SLH-DSA-SHA2-192s and SLH-DSA-SHAKE-256s. A sigVer case
keeps the public key, message, context, signature and the expected verdict. A sigGen case keeps the deterministic
signatures over an empty context, the mode P2QH signs in: the secret and
public keys, message and expected signature.
"""

import json
import sys

PARAMETER_SETS = {
    "ML-DSA-44",
    "ML-DSA-65",
    "ML-DSA-87",
    "SLH-DSA-SHA2-128s",
    "SLH-DSA-SHA2-192s",
    "SLH-DSA-SHAKE-256s",
}


def extract(path):
    with open(path) as f:
        doc = json.load(f)
    cases = []
    for group in doc["testGroups"]:
        if group.get("parameterSet") not in PARAMETER_SETS:
            continue
        if group.get("signatureInterface") != "external" or group.get("preHash") != "pure":
            continue
        for test in group["tests"]:
            cases.append(
                {
                    "parameter_set": group["parameterSet"],
                    "tc_id": test["tcId"],
                    "pk": test["pk"],
                    "message": test["message"],
                    "context": test.get("context", ""),
                    "signature": test["signature"],
                    "test_passed": bool(test["testPassed"]),
                    "reason": test.get("reason", ""),
                }
            )
    return doc, cases


def extract_siggen(path):
    with open(path) as f:
        doc = json.load(f)
    cases = []
    for group in doc["testGroups"]:
        if group.get("parameterSet") not in PARAMETER_SETS:
            continue
        if group.get("signatureInterface") != "external" or group.get("preHash") != "pure":
            continue
        if not group.get("deterministic"):
            continue
        for test in group["tests"]:
            if test.get("context", "") != "" or test.get("deferred"):
                continue
            cases.append(
                {
                    "parameter_set": group["parameterSet"],
                    "tc_id": test["tcId"],
                    "sk": test["sk"],
                    "pk": test["pk"],
                    "message": test["message"],
                    "signature": test["signature"],
                }
            )
    return doc, cases


def main(argv):
    siggen = len(argv) == 5 and argv[1] == "--siggen"
    if siggen:
        argv = argv[:1] + argv[2:]
    if len(argv) != 4:
        sys.exit(__doc__)
    cases = []
    sources = []
    for path in argv[1:3]:
        doc, found = extract_siggen(path) if siggen else extract(path)
        sources.append(
            {"algorithm": doc["algorithm"], "revision": doc["revision"], "vsId": doc["vsId"]}
        )
        cases.extend(found)
    with open(argv[3], "w") as f:
        json.dump({"sources": sources, "cases": cases}, f, indent=1)
        f.write("\n")
    if siggen:
        per_set = {}
        for case in cases:
            per_set[case["parameter_set"]] = per_set.get(case["parameter_set"], 0) + 1
        for name, count in sorted(per_set.items()):
            print(f"{name}: {count} deterministic empty-context signatures")
        return
    per_set = {}
    for case in cases:
        counts = per_set.setdefault(case["parameter_set"], [0, 0])
        counts[0 if case["test_passed"] else 1] += 1
    for name, (ok, bad) in sorted(per_set.items()):
        print(f"{name}: {ok} valid, {bad} invalid")


if __name__ == "__main__":
    main(sys.argv)
