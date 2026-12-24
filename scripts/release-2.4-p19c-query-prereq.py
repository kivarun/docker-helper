#!/usr/bin/env python3
"""Metadata-only SELinux query prerequisite validator for R7-F12-P19c.

Loads the binary policy metadata once and validates that each query tuple's
source/target types or attributes, object classes, and permissions exist.
It executes no allow-rule query and is not a verification query engine.
Strict sesearch assertions remain the authoritative fail-closed checks.
"""
import argparse
import sys

try:
    import setools
except Exception as exc:  # pragma: no cover - reported on the reference VM
    print(f"P19C-QUERY-PREREQ-FATAL import setools: {exc}", file=sys.stderr)
    sys.exit(2)


def split_names(value):
    if not value:
        return []
    return [x.strip() for x in value.split(",") if x.strip()]


def build_metadata(policy):
    types = set()
    for alias_deref in (True, False):
        try:
            types.update(str(t) for t in setools.TypeQuery(policy, alias_deref=alias_deref).results())
        except Exception:
            pass
    attrs = set()
    try:
        attrs.update(str(a) for a in setools.TypeAttributeQuery(policy).results())
    except Exception:
        pass
    classes = {}
    try:
        for c in setools.ObjClassQuery(policy).results():
            perms = {str(p) for p in c.perms}
            try:
                perms.update(str(p) for p in c.common.perms)
            except Exception:
                pass
            classes[str(c)] = perms
    except Exception:
        pass
    return {"types": types, "attrs": attrs, "classes": classes}


def validate(meta, source, target, classes, perms):
    if source and source not in meta["types"] and source not in meta["attrs"]:
        return "type-absent", f"source type/attribute absent: {source}"
    if target and target not in meta["types"] and target not in meta["attrs"]:
        return "type-absent", f"target type/attribute absent: {target}"
    available = set()
    for cls in classes:
        if cls not in meta["classes"]:
            return "invalid-class", f"object class absent: {cls}"
        available.update(meta["classes"][cls])
    missing = [p for p in perms if p not in available]
    if missing:
        return "invalid-perm", f"permission(s) invalid for class {','.join(classes) or '*'}: {','.join(missing)}"
    return "validated", "prerequisites valid"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--policy", required=True)
    ap.add_argument("--specs", required=True)
    args = ap.parse_args()
    try:
        policy = setools.SELinuxPolicy(args.policy)
        meta = build_metadata(policy)
    except Exception as exc:
        print(f"P19C-QUERY-PREREQ-FATAL policy metadata load: {exc}", file=sys.stderr)
        return 2

    failures = 0
    print("id\toutcome\tdetail")
    with open(args.specs, encoding="utf-8") as fh:
        for line in fh:
            line = line.rstrip("\n")
            if not line.strip():
                continue
            parts = line.split("|")
            while len(parts) < 5:
                parts.append("")
            qid, source, target, class_s, perm_s = parts[:5]
            if target == "self":
                target = source
            outcome, detail = validate(meta, source, target, split_names(class_s), split_names(perm_s))
            print(f"{qid}\t{outcome}\t{detail}")
            if outcome != "validated":
                failures += 1
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
