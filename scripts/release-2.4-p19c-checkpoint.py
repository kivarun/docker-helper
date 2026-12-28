#!/usr/bin/env python3
"""Checkpoint creation, verification and final aggregation for staged R7-F12-P19c.

Five-stage lineage: 1a -> 1b -> 2a -> 2b -> 3. Metadata and digest machinery
only; no policy query and no authority grant.
"""
import argparse
import datetime
import hashlib
import json
import os
import sys

SCHEMA = "r7-f12p19c-checkpoint/v2"
STAGE_ORDER = ["1a", "1b", "2a", "2b", "3"]
STAGE_NAMES = {"1a": "P0/A", "1b": "B/C", "2a": "W arms 1-10", "2b": "W arms 11-21 + retained", "3": "V/Z"}
REQUIRED_ASSERTIONS = {
    "1a": [
        "source.identity", "p0.reference_identity", "p0.pure_store_workload_type_absent",
        "p0.pure_store_no_workload_socket_authority", "p0.pure_store_no_forbidden_socket_authority",
        "p0.policy_sha_base", "a.composition_policy_sha", "a.canonical_build_rc",
        "a.canonical_image_verified", "a.canonical_image_user", "stage.no_mismatch", "stage.no_conflicts",
    ],
    "1b": [
        "input_checkpoint_verified", "b.starting_composition_verified", "b.prospective_policy_sha",
        "b.c11_negative_control_reproduced", "c.corrected_build_rc", "c.corrected_image_verified",
        "c.prospective_policy_sha_matches_b", "c.c11_absent_on_corrected", "c.failure_control_reproduced",
        "stage.no_mismatch", "stage.no_conflicts",
    ],
    "2a": [
        "input_checkpoint_verified", "w.starting_composition_verified", "w.full_build_rc",
        "w.first_10_arms_complete", "w.individual_withdrawal_transitions_first10",
        "stage.no_mismatch", "stage.no_conflicts",
    ],
    "2b": [
        "input_checkpoint_verified", "w.starting_composition_verified", "w.remaining_11_arms_complete",
        "w.individual_withdrawal_transitions_remaining11", "w.full_withdrawal_ledger_complete",
        "w.kept_composition_policy_sha", "w.kept_build_rc", "w.status_success",
        "stage.no_mismatch", "stage.no_conflicts",
    ],
    "3": [
        "input_checkpoint_verified", "v.kept_composition_reconstructed", "v.canonical_build_rc",
        "v.execprobe_build_rc", "v.observer_build_rc", "v.observer_removed_restored",
        "z.deny_again_gate_ctx", "z.pure_policy_restored", "stage.no_mismatch", "stage.no_conflicts",
    ],
}
_common_state = [
    "policy_sha_base", "base_modules_sha256", "accepted_r3_policy_sha256",
    "p19c_b_prospective_policy_sha", "p19c_c_prospective_policy_sha", "candidate_binary_sha256",
]
REQUIRED_STATE_KEYS = {
    "1a": ["policy_sha_base", "base_modules_sha256", "accepted_r3_policy_sha256",
           "baseline_rpm_sha256", "baseline_binary_sha256"],
    "1b": ["policy_sha_base", "base_modules_sha256", "accepted_r3_policy_sha256",
           "baseline_rpm_sha256", "baseline_binary_sha256", "p19c_b_prospective_policy_sha",
           "p19c_c_prospective_policy_sha", "candidate_binary_sha256", "c_status"],
    "2a": _common_state + ["c_status", "w_completed_arms", "w_ledger_rows",
                            "w_kept_rows", "w_removable_rows", "w_conditional_rows"],
    "2b": _common_state + ["c_status", "w_completed_arms", "w_ledger_rows",
                            "kept_rows", "w_kept_policy_sha256", "w_status"],
    "3": _common_state + ["final_policy_sha", "kept_rows", "w_status", "c_status"],
}


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def die(message):
    print(f"P19C-CHECKPOINT-ERROR: {message}", file=sys.stderr)
    return 1


def require(condition, message):
    if not condition:
        raise ValueError(message)


def nonempty_str(value):
    return isinstance(value, str) and value.strip() != ""


def prev_stage(stage):
    i = STAGE_ORDER.index(stage)
    return STAGE_ORDER[i - 1] if i > 0 else None


def validate_lineage(lineage, stage):
    require(isinstance(lineage, list), "lineage must be a list")
    idx = STAGE_ORDER.index(stage)
    require(len(lineage) == idx, f"lineage length must be {idx} for stage {stage}")
    for i, entry in enumerate(lineage):
        require(isinstance(entry, dict), "lineage entry must be an object")
        require(entry.get("stage") == STAGE_ORDER[i],
                f"lineage stage must be {STAGE_ORDER[i]} (got {entry.get('stage')})")
        require(nonempty_str(entry.get("sha256")) and len(entry["sha256"]) == 64,
                f"lineage stage {STAGE_ORDER[i]} sha256 invalid")


def validate_assertions(assertions, stage, require_pass=True):
    require(isinstance(assertions, dict), "mandatory_assertions must be an object")
    missing = [k for k in REQUIRED_ASSERTIONS[stage] if k not in assertions]
    require(not missing, f"mandatory assertions missing: {','.join(missing)}")
    for key in REQUIRED_ASSERTIONS[stage]:
        value = assertions[key]
        require(isinstance(value, dict), f"mandatory assertion {key} must be an object")
        if require_pass:
            require(value.get("result") == "PASS", f"mandatory assertion {key} is not PASS")
        else:
            require(value.get("result") in ("PASS", "FAIL", "SKIPPED", "UNKNOWN"),
                    f"mandatory assertion {key} result invalid")
        require(nonempty_str(value.get("value")), f"mandatory assertion {key} value missing")
        require(nonempty_str(value.get("evidence")), f"mandatory assertion {key} evidence missing")


def validate_state(state, stage, require_complete=True):
    require(isinstance(state, dict), "state must be an object")
    if require_complete:
        missing = [k for k in REQUIRED_STATE_KEYS[stage] if not nonempty_str(state.get(k))]
        require(not missing, f"state keys missing: {','.join(missing)}")


def validate_composition(comp, stage):
    require(isinstance(comp, dict), "composition must be an object")
    for key in ("p19c_base_sha256", "p19c_candidates_sha256", "full12_sha256"):
        require(nonempty_str(comp.get(key)) and len(comp[key]) == 64, f"composition {key} missing/invalid")
    for key in ("cil_inventory", "module_priorities", "p19c_composition"):
        require(isinstance(comp.get(key), list) and comp[key], f"composition {key} must be a non-empty list")
    require(len(comp["p19c_composition"]) == 22, "p19c_composition must contain 22 modules")
    for entry in comp["p19c_composition"]:
        require(isinstance(entry, dict), "p19c_composition entry invalid")
        require(nonempty_str(entry.get("module")) and nonempty_str(entry.get("cil_sha256")) and entry.get("priority") == 400,
                "p19c_composition entry missing module/cil_sha256/priority 400")
    require(isinstance(comp.get("composition_digests"), dict), "composition_digests missing")
    dig = comp["composition_digests"]
    if stage == "1a":
        require(isinstance(comp.get("accepted_r3_composition"), list) and comp["accepted_r3_composition"],
                "accepted_r3_composition missing")
        require(nonempty_str(dig.get("accepted_r3_policy_sha256")) and len(dig["accepted_r3_policy_sha256"]) == 64,
                "accepted_r3_policy_sha256 missing/invalid")
    else:
        require(nonempty_str(dig.get("p19c_full_policy_sha256")) and len(dig["p19c_full_policy_sha256"]) == 64,
                "p19c_full_policy_sha256 missing/invalid")
    if stage in ("2b", "3"):
        retained = comp.get("retained_composition")
        require(isinstance(retained, dict), "retained_composition missing")
        require(isinstance(retained.get("rows"), list) and retained["rows"], "retained rows missing")
        require(isinstance(retained.get("modules"), list) and retained["modules"], "retained modules missing")
        require(nonempty_str(retained.get("policy_sha256")) and len(retained["policy_sha256"]) == 64,
                "retained policy_sha256 missing/invalid")


def validate_identities(doc):
    for key in ("stage", "source_commit", "diagnostic_contract", "reference", "candidates"):
        require(key in doc, f"missing top-level field: {key}")
    require(doc.get("schema") == SCHEMA, "schema mismatch")
    require(doc.get("stage") in STAGE_ORDER, "invalid stage")
    require(nonempty_str(doc.get("source_commit")), "source_commit missing")
    dc = doc.get("diagnostic_contract")
    require(isinstance(dc, dict), "diagnostic_contract must be an object")
    for key in ("id", "guest_script_sha256", "contract_sha256"):
        require(nonempty_str(dc.get(key)), f"diagnostic_contract {key} missing")
    ref = doc.get("reference")
    require(isinstance(ref, dict), "reference must be an object")
    for key in ("manifest_sha256", "kernel_release", "policy_sha256", "repo_repomd_sha256"):
        require(nonempty_str(ref.get(key)), f"reference {key} missing")
    cand = doc.get("candidates")
    require(isinstance(cand, dict), "candidates must be an object")
    for key in ("new_rpm_sha256", "baseline_rpm_sha256", "expected_pp_sha256"):
        require(nonempty_str(cand.get(key)) and len(cand[key]) == 64, f"candidates {key} missing/invalid")


def validate_restoration(rest, ref, require_verified=False):
    require(isinstance(rest, dict), "restoration must be an object")
    require(rest.get("status") in ("VERIFIED", "UNRESOLVED"), "restoration status invalid")
    if not require_verified and rest.get("status") != "VERIFIED":
        require(nonempty_str(rest.get("reason")), "restoration failure reason missing")
        require(rest.get("deadline_ok") in (True, False), "restoration deadline_ok missing")
        return
    if rest.get("status") == "VERIFIED":
        for key in ("reason", "policy_sha256", "modules_sha256"):
            require(nonempty_str(rest.get(key)), f"restoration {key} missing")
        require(rest.get("policy_sha256") == ref.get("policy_sha256"),
                "restoration policy_sha256 does not equal reference policy_sha256")
        require(isinstance(rest.get("modules_count"), int) and rest["modules_count"] > 0,
                "restoration modules_count invalid")
        require(rest.get("enforcing") == "Enforcing", "restoration enforcing not Enforcing")
        require(rest.get("diagnostic_residue") in ("none", "absent"), "restoration residue not none")
        require(rest.get("constraint_canonical") is True, "restoration constraint canonical not true")
        require(rest.get("deadline_ok") is True, "restoration deadline not satisfied")


def validate_stage_result(doc):
    res = doc.get("stage_result")
    require(isinstance(res, dict), "stage_result must be an object")
    require(res.get("result") in ("PASS", "FAIL"), "stage_result result invalid")
    require(isinstance(res.get("mismatches"), int) and res["mismatches"] >= 0, "stage_result mismatches invalid")
    require(isinstance(res.get("conflicts"), int) and res["conflicts"] >= 0, "stage_result conflicts invalid")
    status = doc.get("status")
    require(status in ("STAGE_PASS", "STAGE_FAIL", "RESTORATION_FAILED"), "checkpoint status invalid")
    rest_status = doc.get("restoration", {}).get("status")
    if status == "STAGE_PASS":
        require(res["result"] == "PASS" and res["mismatches"] == 0 and res["conflicts"] == 0,
                "STAGE_PASS requires PASS with zero mismatches/conflicts")
        require(rest_status == "VERIFIED", "STAGE_PASS requires VERIFIED restoration")
    elif status == "STAGE_FAIL":
        require(rest_status == "VERIFIED", "STAGE_FAIL requires VERIFIED restoration")
        require(res["result"] != "PASS" or res["mismatches"] or res["conflicts"],
                "STAGE_FAIL must record failed stage result/mismatch/conflict")
    else:
        require(rest_status != "VERIFIED", "RESTORATION_FAILED requires non-VERIFIED restoration")


def validate_input(doc):
    ic = doc.get("input_checkpoint")
    require(isinstance(ic, dict), "input_checkpoint must be an object")
    stage = doc["stage"]
    lineage = doc.get("lineage")
    validate_lineage(lineage, stage)
    prev = prev_stage(stage)
    if prev is None:
        require(ic.get("stage") == "none" and ic.get("sha256") == "none" and ic.get("path") == "none",
                "stage 1a input_checkpoint must be none")
    else:
        require(ic.get("stage") == prev, f"input_checkpoint stage must be {prev}")
        require(nonempty_str(ic.get("sha256")) and len(ic["sha256"]) == 64, "input_checkpoint sha256 invalid")
        require(lineage[-1]["stage"] == prev and lineage[-1]["sha256"] == ic["sha256"],
                "input_checkpoint must equal last lineage entry")
        require(nonempty_str(ic.get("path")), "input_checkpoint path missing")


def validate_doc_semantics(doc, require_pass=False):
    validate_identities(doc)
    stage = doc["stage"]
    validate_input(doc)
    passing = require_pass or doc.get("status") == "STAGE_PASS"
    if passing:
        validate_composition(doc.get("composition"), stage)
        validate_restoration(doc.get("restoration"), doc["reference"], require_verified=True)
    else:
        require(isinstance(doc.get("composition"), dict), "composition must be an object")
        validate_restoration(doc.get("restoration"), doc["reference"], require_verified=False)
    validate_assertions(doc.get("mandatory_assertions"), stage, require_pass=passing)
    validate_state(doc.get("state"), stage, require_complete=passing)
    validate_stage_result(doc)
    raw = doc.get("raw_evidence")
    require(isinstance(raw, dict), "raw_evidence must be an object")
    require(isinstance(raw.get("files"), list) and raw["files"], "raw_evidence files missing")
    require(nonempty_str(raw.get("manifest_sha256")) and len(raw["manifest_sha256"]) == 64,
            "raw_evidence manifest_sha256 invalid")
    seen = set()
    paths = []
    for entry in raw["files"]:
        require(isinstance(entry, dict), "raw_evidence entry must be an object")
        p = entry.get("path")
        require(nonempty_str(p) and not p.startswith("/") and ".." not in p.split("/"),
                f"invalid raw evidence path: {p}")
        require(p not in seen, f"duplicate raw evidence path: {p}")
        seen.add(p)
        paths.append(p)
        require(nonempty_str(entry.get("sha256")) and len(entry["sha256"]) == 64, f"raw sha invalid: {p}")
        require(isinstance(entry.get("bytes"), int) and entry["bytes"] >= 0, f"raw size invalid: {p}")
    require(paths == sorted(paths), "raw_evidence files must be sorted by path")


def build_evidence_manifest(evidence_dir, exclude_names):
    files = []
    for root, dirs, names in os.walk(evidence_dir):
        dirs.sort()
        for name in sorted(names):
            full = os.path.join(root, name)
            rel = os.path.relpath(full, evidence_dir).replace(os.sep, "/")
            if rel in exclude_names or not os.path.isfile(full):
                continue
            files.append({"path": rel, "sha256": sha256_file(full), "bytes": os.path.getsize(full)})
    files.sort(key=lambda x: x["path"])
    lines = "".join(f"{x['sha256']}  {x['path']}\n" for x in files)
    return {"manifest_sha256": hashlib.sha256(lines.encode()).hexdigest(), "file_count": len(files), "files": files}


def verify_evidence_files(checkpoint, evidence_dir, checkpoint_path):
    raw = checkpoint["raw_evidence"]
    expected = {entry["path"]: (entry["sha256"], entry["bytes"]) for entry in raw["files"]}
    digest_file = checkpoint_path + ".sha256"
    allowed_extra = {
        os.path.relpath(checkpoint_path, evidence_dir).replace(os.sep, "/"),
        os.path.relpath(digest_file, evidence_dir).replace(os.sep, "/"),
    }
    actual = {}
    for root, dirs, names in os.walk(evidence_dir):
        dirs.sort()
        for name in sorted(names):
            full = os.path.join(root, name)
            rel = os.path.relpath(full, evidence_dir).replace(os.sep, "/")
            if rel in allowed_extra or not os.path.isfile(full):
                continue
            actual[rel] = (sha256_file(full), os.path.getsize(full))
    missing = sorted(set(expected) - set(actual))
    extra = sorted(set(actual) - set(expected))
    require(not missing, f"raw evidence files missing: {','.join(missing[:5])}")
    require(not extra, f"unexpected raw evidence files: {','.join(extra[:5])}")
    for rel, (sha, size) in expected.items():
        require(actual[rel][0] == sha, f"raw evidence digest mismatch: {rel}")
        require(actual[rel][1] == size, f"raw evidence size mismatch: {rel}")
    for key, value in checkpoint["mandatory_assertions"].items():
        require(value["evidence"] in expected,
                f"mandatory assertion {key} evidence file not in raw evidence: {value['evidence']}")
    declares = "".join(f"{entry['sha256']}  {entry['path']}\n" for entry in raw["files"])
    require(hashlib.sha256(declares.encode()).hexdigest() == raw["manifest_sha256"],
            "raw evidence manifest digest mismatch")


def load_checkpoint(path, expected_sha=None, require_companion=False):
    require(os.path.isfile(path), f"checkpoint missing: {path}")
    actual = sha256_file(path)
    if require_companion:
        sha_path = path + ".sha256"
        require(os.path.isfile(sha_path), f"checkpoint digest file missing: {sha_path}")
        try:
            declared = open(sha_path, encoding="utf-8").read().split()[0]
        except Exception as exc:
            raise ValueError(f"checkpoint digest file invalid: {exc}")
        require(declared == actual, "checkpoint companion digest mismatch")
    if expected_sha is not None:
        require(actual == expected_sha, f"checkpoint digest mismatch: expected={expected_sha} actual={actual}")
    try:
        doc = json.load(open(path, encoding="utf-8"))
    except Exception as exc:
        raise ValueError(f"checkpoint JSON invalid: {exc}")
    validate_doc_semantics(doc)
    return doc, actual


def compare_identities(checkpoint, current, stage):
    for key in ("source_commit", "diagnostic_contract", "reference", "candidates"):
        require(checkpoint.get(key) == current.get(key), f"checkpoint/current identity mismatch: {key}")
    require(current.get("stage") == stage, "current stage mismatch")
    cur = current.get("composition", {})
    start = cur.get("starting_composition")
    require(isinstance(start, dict), "current starting_composition missing")
    comp = checkpoint["composition"]
    if stage == "1b":
        require(start.get("modules") == comp["p19c_composition"],
                "reconstructed B/C composition modules/CIL/priority do not match stage 1a checkpoint")
        require(nonempty_str(start.get("policy_sha256")), "reconstructed B/C composition policy sha missing")
    elif stage in ("2a", "2b"):
        require(start.get("modules") == comp["p19c_composition"],
                "reconstructed W starting composition modules/CIL/priority do not match input checkpoint")
        require(start.get("policy_sha256") == comp["composition_digests"]["p19c_full_policy_sha256"],
                "reconstructed W starting composition policy digest does not match input checkpoint")
    elif stage == "3":
        retained = comp["retained_composition"]
        require(start.get("rows") == retained["rows"], "reconstructed retained rows mismatch")
        require(start.get("modules") == retained["modules"], "reconstructed retained modules mismatch")
        require(start.get("policy_sha256") == retained["policy_sha256"], "reconstructed retained policy mismatch")


def validate_chain_entry_file(chain_dir, entry, stage):
    path = os.path.join(chain_dir, f"stage{stage}.json")
    require(os.path.isfile(path), f"lineage checkpoint missing: {path}")
    actual = sha256_file(path)
    require(actual == entry["sha256"], f"lineage checkpoint digest mismatch for stage {stage}")
    doc, _ = load_checkpoint(path, entry["sha256"])
    require(doc["stage"] == stage, f"lineage checkpoint stage mismatch: {path}")
    require(doc["status"] == "STAGE_PASS", f"lineage checkpoint stage {stage} not PASS")
    require(doc["restoration"]["status"] == "VERIFIED", f"lineage checkpoint stage {stage} restoration not VERIFIED")
    validate_composition(doc["composition"], stage)
    validate_assertions(doc["mandatory_assertions"], stage, require_pass=True)
    validate_state(doc["state"], stage, require_complete=True)
    return doc


def validate_lineage_files(checkpoint, chain_dir):
    stage = checkpoint["stage"]
    idx = STAGE_ORDER.index(stage)
    lineage = checkpoint["lineage"]
    require([x["stage"] for x in lineage] == STAGE_ORDER[:idx], "lineage stage order mismatch")
    for i, entry in enumerate(lineage):
        s = STAGE_ORDER[i]
        doc = validate_chain_entry_file(chain_dir, entry, s)
        require(doc.get("lineage") == lineage[:i], f"lineage chain mismatch at stage {s}")
        require(doc["status"] == "STAGE_PASS", f"lineage stage {s} not PASS")


def cmd_create(args):
    try:
        body = json.load(open(args.metadata, encoding="utf-8"))
        require(isinstance(body, dict), "metadata body must be an object")
        if os.path.exists(args.output) or os.path.exists(args.output + ".sha256"):
            raise ValueError(f"checkpoint output already exists (duplicate): {args.output}")
        stage = body.get("stage")
        require(stage in STAGE_ORDER, "stage invalid")
        require(body.get("schema") == SCHEMA, "schema mismatch")
        require(body.get("stage_name") == STAGE_NAMES[stage], "stage_name mismatch")
        if not nonempty_str(body.get("created_at_utc")):
            body["created_at_utc"] = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        exclude = {os.path.basename(args.output), os.path.basename(args.output + ".sha256")}
        body["raw_evidence"] = build_evidence_manifest(args.evidence_dir, exclude)
        validate_doc_semantics(body)
        ev_paths = {e["path"] for e in body["raw_evidence"]["files"]}
        for key, value in body["mandatory_assertions"].items():
            require(value["evidence"] in ev_paths, f"mandatory assertion {key} evidence not in raw evidence")
        payload = json.dumps(body, sort_keys=True, indent=2, ensure_ascii=True) + "\n"
        with open(args.output, "x", encoding="utf-8") as fh:
            fh.write(payload)
        digest = sha256_file(args.output)
        with open(args.output + ".sha256", "x", encoding="utf-8") as fh:
            fh.write(f"{digest}  {os.path.basename(args.output)}\n")
        print(f"P19C-CHECKPOINT-CREATED stage={stage} sha256={digest} files={body['raw_evidence']['file_count']}")
        return 0
    except Exception as exc:
        return die(str(exc))


def cmd_verify(args):
    try:
        doc, digest = load_checkpoint(args.checkpoint, args.expected_sha, require_companion=True)
        stage = args.stage
        require(stage in STAGE_ORDER and stage != "1a", "verify --stage must be 1b, 2a, 2b, or 3")
        prev = prev_stage(stage)
        require(doc["stage"] == prev, f"input checkpoint stage {doc['stage']} is not {prev}")
        require(doc["status"] == "STAGE_PASS", "input checkpoint is not STAGE_PASS")
        require(doc["restoration"]["status"] == "VERIFIED", "input checkpoint restoration not VERIFIED")
        current = json.load(open(args.current, encoding="utf-8"))
        require(isinstance(current, dict) and current.get("stage") == stage, "current metadata stage mismatch")
        if args.skip_composition:
            for key in ("source_commit", "diagnostic_contract", "reference", "candidates"):
                require(doc.get(key) == current.get(key), f"checkpoint/current identity mismatch: {key}")
        else:
            compare_identities(doc, current, stage)
        verify_evidence_files(doc, args.input_evidence_dir, args.checkpoint)
        validate_lineage_files(doc, args.chain_dir or args.input_evidence_dir)
        print(f"P19C-CHECKPOINT-VERIFIED stage={stage} input_stage={doc['stage']} input_sha256={digest}")
        return 0
    except Exception as exc:
        return die(str(exc))


def cmd_aggregate(args):
    try:
        doc3, digest3 = load_checkpoint(args.checkpoint, args.expected_sha, require_companion=True)
        require(doc3["stage"] == "3", "aggregate requires stage 3 checkpoint")
        require(doc3["status"] == "STAGE_PASS", "stage 3 checkpoint is not STAGE_PASS")
        require(doc3["restoration"]["status"] == "VERIFIED", "stage 3 restoration not VERIFIED")
        validate_lineage_files(doc3, args.chain_dir)
        require([x["stage"] for x in doc3["lineage"]] == STAGE_ORDER[:4], "stage 3 lineage mismatch")
        stages = []
        for entry in doc3["lineage"]:
            p = os.path.join(args.chain_dir, f"stage{entry['stage']}.json")
            require(os.path.isfile(p), "aggregate lineage file missing")
            stages.append({"stage": entry["stage"], "sha256": entry["sha256"], "status": "STAGE_PASS", "restoration": "VERIFIED"})
        stages.append({"stage": "3", "sha256": digest3, "status": doc3["status"], "restoration": doc3["restoration"]["status"]})
        output = {
            "schema": "r7-f12p19c-final-verdict/v2", "result": "PASS", "stages": stages,
            "final_policy_sha256": doc3["restoration"]["policy_sha256"],
            "reference_policy_sha256": doc3["reference"]["policy_sha256"],
            "stage3_checkpoint_sha256": digest3, "lineage_count": 5,
        }
        require(output["final_policy_sha256"] == output["reference_policy_sha256"], "final policy != reference policy")
        with open(args.output, "w", encoding="utf-8") as fh:
            json.dump(output, fh, sort_keys=True, indent=2, ensure_ascii=True); fh.write("\n")
        print(f"P19C-FINAL-AGGREGATE=PASS stages=1a,1b,2a,2b,3 stage3_sha256={digest3}")
        return 0
    except Exception as exc:
        try:
            with open(args.output, "w", encoding="utf-8") as fh:
                json.dump({"schema": "r7-f12p19c-final-verdict/v2", "result": "FAIL", "detail": str(exc)},
                          fh, sort_keys=True, indent=2, ensure_ascii=True); fh.write("\n")
        except Exception:
            pass
        return die(str(exc))


def main():
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)
    c = sub.add_parser("create")
    c.add_argument("--metadata", required=True); c.add_argument("--evidence-dir", required=True); c.add_argument("--output", required=True)
    c.set_defaults(func=cmd_create)
    v = sub.add_parser("verify")
    v.add_argument("--stage", required=True); v.add_argument("--checkpoint", required=True)
    v.add_argument("--expected-sha", required=True); v.add_argument("--input-evidence-dir", required=True)
    v.add_argument("--current", required=True); v.add_argument("--chain-dir"); v.add_argument("--skip-composition", action="store_true")
    v.set_defaults(func=cmd_verify)
    a = sub.add_parser("aggregate")
    a.add_argument("--checkpoint", required=True); a.add_argument("--expected-sha", required=True)
    a.add_argument("--chain-dir", required=True); a.add_argument("--output", required=True)
    a.set_defaults(func=cmd_aggregate)
    args = ap.parse_args()
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
