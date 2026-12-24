#!/usr/bin/env python3
"""Strict SETools in-process policy query engine for R7-F12 refopt.

Loads a binary SELinux policy once and executes query specifications against the
same setools.SELinuxPolicy object.  The strict sesearch CLI remains the
reference oracle; this engine records its own outcome vocabulary so successful
zero matches, successful matches, prerequisite failures and execution failures
are never conflated.
"""
import argparse
import hashlib
import os
import sys
import time

try:
    import setools
except Exception as exc:  # pragma: no cover - reported on the reference VM
    print(f"REFOPT-QUERY-ENGINE-FATAL import setools: {exc}", file=sys.stderr)
    sys.exit(2)


def split_names(value):
    if not value:
        return []
    return [x.strip() for x in value.split(",") if x.strip()]


def build_metadata(policy):
    types = set()
    for alias_deref in (True, False):
        try:
            q = setools.TypeQuery(policy, alias_deref=alias_deref)
            types.update(str(t) for t in q.results())
        except Exception:
            pass
    attrs = set()
    try:
        for a in setools.TypeAttributeQuery(policy).results():
            attrs.add(str(a))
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


def validate_spec(meta, source, target, tclasses, perms):
    if source and source not in meta["types"] and source not in meta["attrs"]:
        return "type-absent", f"source type/attribute absent: {source}"
    if target and target not in meta["types"] and target not in meta["attrs"]:
        return "type-absent", f"target type/attribute absent: {target}"
    cls_perms = set()
    for cls in tclasses:
        if cls not in meta["classes"]:
            return "invalid-class", f"object class absent: {cls}"
        cls_perms.update(meta["classes"][cls])
    if perms:
        missing = [p for p in perms if p not in cls_perms]
        if missing:
            return "invalid-perm", f"permission(s) invalid for class {','.join(tclasses) or '*'}: {','.join(missing)}"
    return "validated", "prerequisites valid"


def result_lines(query):
    return sorted(str(rule) for rule in query.results())


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--policy", required=True)
    ap.add_argument("--specs", required=True)
    ap.add_argument("--outdir", required=True)
    ap.add_argument("--timings", required=True)
    ap.add_argument("--mode", choices=("allow", "validate", "allowxperm-all"), default="allow")
    args = ap.parse_args()

    os.makedirs(args.outdir, exist_ok=True)
    timings = []

    def timed(label, kind, index, qid, fn):
        t0 = time.monotonic_ns()
        value = fn()
        t1 = time.monotonic_ns()
        timings.append((label, kind, index, qid, t1 - t0, (t1 - t0) // 1000000))
        return value

    t0 = time.monotonic_ns()
    try:
        policy = setools.SELinuxPolicy(args.policy)
    except Exception as exc:
        with open(args.timings, "w", encoding="utf-8") as fh:
            fh.write("label\tkind\tindex\tid\tduration_ns\tduration_ms\n")
        print(f"REFOPT-QUERY-ENGINE-FATAL policy load: {exc}", file=sys.stderr)
        sys.exit(2)
    t1 = time.monotonic_ns()
    timings.append(("policy_load", "engine", 0, "", t1 - t0, (t1 - t0) // 1000000))
    meta = timed("metadata_build", "engine", 0, "", lambda: build_metadata(policy))

    if args.mode == "allowxperm-all":
        outfile = os.path.join(args.outdir, "all-allowxperm.txt")
        try:
            q = setools.TERuleQuery(policy, ruletype=[setools.TERuletype.allowxperm])
            lines = timed("query_all_allowxperm", "all", 0, "allowxperm", lambda: result_lines(q))
            with open(outfile, "w", encoding="utf-8") as fh:
                for line in lines:
                    fh.write(line + "\n")
            digest = hashlib.sha256("\n".join(lines).encode()).hexdigest() if lines else hashlib.sha256(b"").hexdigest()
            results = [("all", "allowxperm", "", "", "", "", "", "success-zero" if not lines else "success-match", len(lines), digest, "")]
        except Exception as exc:
            results = [("all", "allowxperm", "", "", "", "", "", "execution-error", -1, "", f"{type(exc).__name__}: {exc}")]
    else:
        results = []
        with open(args.specs, encoding="utf-8") as fh:
            specs = [line.rstrip("\n") for line in fh if line.strip()]
        for idx, line in enumerate(specs, 1):
            parts = line.split("|")
            while len(parts) < 7:
                parts.append("")
            kind, qid, source, target, tclass_s, perm_s, expected = parts[:7]
            tclasses = split_names(tclass_s)
            perms = split_names(perm_s)
            outcome, detail = validate_spec(meta, source, target, tclasses, perms)
            if outcome != "validated":
                results.append((str(idx), kind, qid, source, target, tclass_s, perm_s, outcome, -1, "", detail))
                continue
            if args.mode == "validate":
                results.append((str(idx), kind, qid, source, target, tclass_s, perm_s, "validated", -1, "", detail))
                continue
            outfile = os.path.join(args.outdir, f"query-{idx:03d}.txt")
            try:
                def run_query():
                    kwargs = {
                        "ruletype": [setools.TERuletype.allow],
                        "source_indirect": True,
                        "target_indirect": True,
                    }
                    if source:
                        kwargs["source"] = source
                    if target:
                        kwargs["target"] = target
                    if perms:
                        kwargs["perms"] = perms
                    if tclasses:
                        q = setools.TERuleQuery(policy, **kwargs)
                        q.tclass = tclasses
                    else:
                        q = setools.TERuleQuery(policy, **kwargs)
                    return result_lines(q)
                lines = timed(f"query_{idx:03d}_{kind}_{qid}", kind, idx, qid, run_query)
                with open(outfile, "w", encoding="utf-8") as fh:
                    for out_line in lines:
                        fh.write(out_line + "\n")
                payload = "".join(line + "\n" for line in lines).encode()
                digest = hashlib.sha256(payload).hexdigest()
                outcome = "success-zero" if not lines else "success-match"
                results.append((str(idx), kind, qid, source, target, tclass_s, perm_s, outcome, len(lines), digest, detail))
            except Exception as exc:
                results.append((str(idx), kind, qid, source, target, tclass_s, perm_s, "execution-error", -1, "", f"{type(exc).__name__}: {exc}"))

    def cell(value):
        text = str(value).replace("\t", " ").replace("\n", " ").replace("\r", " ")
        return text if text else "-"

    with open(os.path.join(args.outdir, "results.tsv"), "w", encoding="utf-8") as fh:
        fh.write("index\tkind\tid\tsource\ttarget\tclass\tperms\toutcome\tcount\tresult_sha256\tdetail\n")
        for row in results:
            fh.write("\t".join(cell(x) for x in row) + "\n")
    with open(args.timings, "w", encoding="utf-8") as fh:
        fh.write("label\tkind\tindex\tid\tduration_ns\tduration_ms\n")
        for row in timings:
            fh.write("\t".join(str(x) for x in row) + "\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
