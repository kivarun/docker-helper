package main

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

const (
	testCommit    = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	testPolicySHA = "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"
)

func writeTestFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func testComposition(stage int) map[string]any {
	mods := make([]map[string]any, 0, 22)
	for i := 0; i < 22; i++ {
		mods = append(mods, map[string]any{
			"module":     "m" + string(rune('a'+i)),
			"cil_sha256": strings.Repeat("b", 64),
			"priority":   400,
		})
	}
	comp := map[string]any{
		"p19c_base_sha256":       strings.Repeat("1", 64),
		"p19c_candidates_sha256": strings.Repeat("2", 64),
		"full12_sha256":          strings.Repeat("3", 64),
		"cil_inventory": []map[string]any{{
			"name": "p19c_base", "module": "m0", "kind": "p19c_base",
			"sha256": strings.Repeat("b", 64), "priority": 400,
		}},
		"module_priorities": []map[string]any{{"module": "m0", "priority": 400}},
		"p19c_composition":  mods,
		"composition_digests": map[string]any{
			"p19c_full_policy_sha256": strings.Repeat("c", 64),
		},
	}
	if stage == 1 {
		comp["accepted_r3_composition"] = []map[string]any{{
			"module": "r0", "cil_sha256": strings.Repeat("e", 64), "priority": 400,
		}}
		comp["composition_digests"].(map[string]any)["accepted_r3_policy_sha256"] = strings.Repeat("d", 64)
	} else {
		comp["retained_composition"] = map[string]any{
			"rows":          []string{"C-20"},
			"modules":       []map[string]any{{"module": "m0", "cil_sha256": strings.Repeat("b", 64), "priority": 400}},
			"policy_sha256": strings.Repeat("e", 64),
		}
		comp["composition_digests"].(map[string]any)["retained_policy_sha256"] = strings.Repeat("e", 64)
	}
	return comp
}

func testAssertions(stage int) map[string]any {
	names := map[int][]string{
		1: {
			"source.identity", "p0.reference_identity", "p0.pure_store_workload_type_absent",
			"p0.pure_store_no_workload_socket_authority", "p0.pure_store_no_forbidden_socket_authority",
			"p0.policy_sha_base", "a.composition_policy_sha", "a.canonical_build_rc",
			"a.canonical_image_verified", "a.canonical_image_user", "b.prospective_policy_sha",
			"b.c11_negative_control_reproduced", "c.corrected_build_rc", "c.corrected_image_verified",
			"c.prospective_policy_sha_matches_b", "c.c11_absent_on_corrected", "c.failure_control_reproduced",
			"stage.no_mismatch", "stage.no_conflicts",
		},
		2: {
			"input_checkpoint_verified", "w.starting_composition_verified", "w.full_build_rc",
			"w.full_withdrawal_ledger_complete", "w.individual_withdrawal_transitions",
			"w.kept_composition_policy_sha", "w.kept_build_rc", "w.status_success",
			"stage.no_mismatch", "stage.no_conflicts",
		},
		3: {
			"input_checkpoint_verified", "v.kept_composition_reconstructed", "v.canonical_build_rc",
			"v.execprobe_build_rc", "v.observer_build_rc", "v.observer_removed_restored",
			"z.deny_again_gate_ctx", "z.pure_policy_restored", "stage.no_mismatch", "stage.no_conflicts",
		},
	}[stage]
	out := map[string]any{}
	for _, n := range names {
		out[n] = map[string]any{"result": "PASS", "value": "ok", "evidence": "assessment.txt"}
	}
	return out
}

func testState(stage int) map[string]any {
	hex := func() string { return strings.Repeat("a", 64) }
	switch stage {
	case 1:
		return map[string]any{
			"policy_sha_base": hex(), "p19c_b_prospective_policy_sha": hex(),
			"p19c_c_prospective_policy_sha": hex(), "baseline_rpm_sha256": hex(),
			"baseline_binary_sha256": hex(), "candidate_binary_sha256": hex(),
		}
	case 2:
		return map[string]any{
			"policy_sha_base": hex(), "p19c_b_prospective_policy_sha": hex(),
			"p19c_c_prospective_policy_sha": hex(), "candidate_binary_sha256": hex(),
			"kept_rows": "C-20\nC-21", "w_kept_policy_sha256": strings.Repeat("e", 64),
			"w_status": "success", "c_status": "success",
		}
	default:
		return map[string]any{
			"policy_sha_base": hex(), "p19c_b_prospective_policy_sha": hex(),
			"p19c_c_prospective_policy_sha": hex(), "candidate_binary_sha256": hex(),
			"final_policy_sha": testPolicySHA,
		}
	}
}

func testRestoration(status string) map[string]any {
	doc := map[string]any{
		"status": status, "reason": "test", "policy_sha256": testPolicySHA,
		"modules_sha256": strings.Repeat("9", 64), "modules_count": 445,
		"enforcing": "Enforcing", "diagnostic_residue": "none",
		"constraint_canonical": true, "deadline_ok": true, "cleanup_rc": 0,
	}
	if status != "VERIFIED" {
		doc["policy_sha256"] = "missing"
		doc["deadline_ok"] = false
	}
	return doc
}

func testIdentity(stage int) map[string]any {
	return map[string]any{
		"stage":         stage,
		"source_commit": testCommit,
		"diagnostic_contract": map[string]any{
			"id": "r7-f12p19c-staged-v1", "guest_script_sha256": strings.Repeat("4", 64),
			"contract_sha256": strings.Repeat("5", 64),
		},
		"reference": map[string]any{
			"manifest_sha256": strings.Repeat("6", 64), "kernel_release": "7.3.9-1-default",
			"policy_sha256": testPolicySHA, "repo_repomd_sha256": strings.Repeat("7", 64),
		},
		"candidates": map[string]any{
			"new_rpm_sha256": strings.Repeat("8", 64), "baseline_rpm_sha256": strings.Repeat("9", 64),
			"expected_pp_sha256": strings.Repeat("0", 64),
		},
	}
}

func testCheckpointBody(stage int, inputStage int, inputSHA string, lineage []map[string]any) map[string]any {
	ic := map[string]any{"stage": 0, "sha256": "none", "path": "none"}
	if stage > 1 {
		ic = map[string]any{
			"stage": inputStage, "sha256": inputSHA,
			"path": "p19c-checkpoint-stage" + string(rune('0'+inputStage)) + ".json",
		}
	}
	body := testIdentity(stage)
	body["schema"] = "r7-f12p19c-checkpoint/v1"
	body["stage_name"] = map[int]string{1: "P0/A/B/C", 2: "W", 3: "V/Z"}[stage]
	body["status"] = "STAGE_PASS"
	body["created_at_utc"] = "2026-12-28T00:00:00Z"
	body["input_checkpoint"] = ic
	body["lineage"] = lineage
	body["composition"] = testComposition(stage)
	body["mandatory_assertions"] = testAssertions(stage)
	body["state"] = testState(stage)
	body["stage_result"] = map[string]any{"result": "PASS", "mismatches": 0, "conflicts": 0, "notes": "test"}
	body["restoration"] = testRestoration("VERIFIED")
	return body
}

func runCheckpoint(t *testing.T, args ...string) (string, error) {
	t.Helper()
	cmd := exec.Command("python3", append([]string{"scripts/release-2.4-p19c-checkpoint.py"}, args...)...)
	out, err := cmd.CombinedOutput()
	return string(out), err
}

func createTestCheckpoint(t *testing.T, stage int, ev string, inputStage int, inputSHA string, lineage []map[string]any) (string, string) {
	t.Helper()
	writeTestFile(t, filepath.Join(ev, "assessment.txt"), "assertions\n")
	writeTestFile(t, filepath.Join(ev, "raw.txt"), "raw\n")
	meta := filepath.Join(t.TempDir(), "metadata.json")
	raw, err := json.Marshal(testCheckpointBody(stage, inputStage, inputSHA, lineage))
	if err != nil {
		t.Fatal(err)
	}
	writeTestFile(t, meta, string(raw))
	cp := filepath.Join(ev, "p19c-checkpoint-stage"+string(rune('0'+stage))+".json")
	out, err := runCheckpoint(t, "create", "--metadata", meta, "--evidence-dir", ev, "--output", cp)
	if err != nil {
		t.Fatalf("create stage %d failed: %v\n%s", stage, err, out)
	}
	shaRaw, err := os.ReadFile(cp + ".sha256")
	if err != nil {
		t.Fatal(err)
	}
	return cp, strings.Fields(string(shaRaw))[0]
}

func testCurrent(stage int, cpStage int) map[string]any {
	cur := testIdentity(stage)
	if stage == 2 {
		cur["composition"] = map[string]any{"starting_composition": map[string]any{
			"modules":       testComposition(1)["p19c_composition"],
			"policy_sha256": strings.Repeat("c", 64),
		}}
	} else if stage == 3 {
		cur["composition"] = map[string]any{"starting_composition": map[string]any{
			"rows":          []string{"C-20"},
			"modules":       []map[string]any{{"module": "m0", "cil_sha256": strings.Repeat("b", 64), "priority": 400}},
			"policy_sha256": strings.Repeat("e", 64),
		}}
	}
	return cur
}

func TestP19cCheckpointChainAndAggregate(t *testing.T) {
	root := t.TempDir()
	ev1 := filepath.Join(root, "ev1")
	cp1, sha1 := createTestCheckpoint(t, 1, ev1, 0, "", []map[string]any{})

	ev2 := filepath.Join(root, "ev2")
	writeTestFile(t, filepath.Join(ev2, "p19c-checkpoint-chain", "stage1.json"), mustRead(t, cp1))
	cp2, sha2 := createTestCheckpoint(t, 2, ev2, 1, sha1, []map[string]any{{"stage": 1, "sha256": sha1}})
	cur2 := filepath.Join(root, "current2.json")
	raw2, _ := json.Marshal(testCurrent(2, 1))
	writeTestFile(t, cur2, string(raw2))
	out, err := runCheckpoint(t, "verify", "--stage", "2", "--checkpoint", cp1, "--expected-sha", sha1,
		"--input-evidence-dir", ev1, "--chain-dir", filepath.Join(ev1, "p19c-checkpoint-chain"), "--current", cur2)
	if err != nil {
		t.Fatalf("verify stage2 failed: %v\n%s", err, out)
	}

	ev3 := filepath.Join(root, "ev3")
	writeTestFile(t, filepath.Join(ev3, "p19c-checkpoint-chain", "stage1.json"), mustRead(t, cp1))
	writeTestFile(t, filepath.Join(ev3, "p19c-checkpoint-chain", "stage2.json"), mustRead(t, cp2))
	lineage3 := []map[string]any{{"stage": 1, "sha256": sha1}, {"stage": 2, "sha256": sha2}}
	cp3, sha3 := createTestCheckpoint(t, 3, ev3, 2, sha2, lineage3)
	cur3 := filepath.Join(root, "current3.json")
	raw3, _ := json.Marshal(testCurrent(3, 2))
	writeTestFile(t, cur3, string(raw3))
	out, err = runCheckpoint(t, "verify", "--stage", "3", "--checkpoint", cp2, "--expected-sha", sha2,
		"--input-evidence-dir", ev2, "--chain-dir", filepath.Join(ev2, "p19c-checkpoint-chain"), "--current", cur3)
	if err != nil {
		t.Fatalf("verify stage3 failed: %v\n%s", err, out)
	}
	agg := filepath.Join(root, "final.json")
	out, err = runCheckpoint(t, "aggregate", "--checkpoint", cp3, "--expected-sha", sha3,
		"--chain-dir", filepath.Join(ev3, "p19c-checkpoint-chain"), "--output", agg)
	if err != nil {
		t.Fatalf("aggregate failed: %v\n%s", err, out)
	}
	var verdict map[string]any
	b, _ := os.ReadFile(agg)
	if err := json.Unmarshal(b, &verdict); err != nil {
		t.Fatal(err)
	}
	if verdict["result"] != "PASS" {
		t.Fatalf("final verdict not PASS: %v", verdict)
	}
	brokenChain := filepath.Join(root, "broken-chain")
	writeTestFile(t, filepath.Join(brokenChain, "stage1.json"), mustRead(t, cp1))
	badAgg := filepath.Join(root, "broken-final.json")
	if out, err := runCheckpoint(t, "aggregate", "--checkpoint", cp3, "--expected-sha", sha3,
		"--chain-dir", brokenChain, "--output", badAgg); err == nil {
		t.Fatalf("aggregate accepted incomplete chain: %s", out)
	}
	var failed map[string]any
	b, _ = os.ReadFile(badAgg)
	if err := json.Unmarshal(b, &failed); err != nil {
		t.Fatal(err)
	}
	if failed["result"] != "FAIL" {
		t.Fatalf("failed aggregate did not record FAIL: %v", failed)
	}
}

func mustRead(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestP19cCheckpointRejectsInvalidInput(t *testing.T) {
	root := t.TempDir()
	ev1 := filepath.Join(root, "ev1")
	cp1, sha1 := createTestCheckpoint(t, 1, ev1, 0, "", []map[string]any{})

	// duplicate checkpoint output
	meta := filepath.Join(root, "dup.json")
	raw, _ := json.Marshal(testCheckpointBody(1, 0, "", []map[string]any{}))
	writeTestFile(t, meta, string(raw))
	if out, err := runCheckpoint(t, "create", "--metadata", meta, "--evidence-dir", ev1, "--output", cp1); err == nil {
		t.Fatalf("duplicate checkpoint output accepted: %s", out)
	}

	// modified checkpoint digest
	if out, err := runCheckpoint(t, "verify", "--stage", "2", "--checkpoint", cp1,
		"--expected-sha", strings.Repeat("0", 64), "--input-evidence-dir", ev1,
		"--current", writeTestJSON(t, root, "cur-ident.json", testIdentity(2)), "--skip-composition"); err == nil {
		t.Fatalf("modified checkpoint digest accepted: %s", out)
	}

	// missing companion digest
	cpNoSha := filepath.Join(root, "nosha.json")
	b := mustRead(t, cp1)
	writeTestFile(t, cpNoSha, b)
	cpNoSha2 := filepath.Join(root, "ev-nosha", "p19c-checkpoint-stage1.json")
	writeTestFile(t, cpNoSha2, b)
	if out, err := runCheckpoint(t, "verify", "--stage", "2", "--checkpoint", cpNoSha2, "--expected-sha", sha1,
		"--input-evidence-dir", filepath.Dir(cpNoSha2),
		"--current", writeTestJSON(t, root, "cur-ident2.json", testIdentity(2)), "--skip-composition"); err == nil {
		t.Fatalf("missing companion digest accepted: %s", out)
	}

	// modified raw evidence
	evMod := filepath.Join(root, "ev-mod")
	if err := os.MkdirAll(evMod, 0o755); err != nil {
		t.Fatal(err)
	}
	cpMod, shaMod := createTestCheckpoint(t, 1, evMod, 0, "", []map[string]any{})
	writeTestFile(t, filepath.Join(evMod, "raw.txt"), "tampered\n")
	if out, err := runCheckpoint(t, "verify", "--stage", "2", "--checkpoint", cpMod, "--expected-sha", shaMod,
		"--input-evidence-dir", evMod,
		"--current", writeTestJSON(t, root, "cur-ident3.json", testIdentity(2)), "--skip-composition"); err == nil {
		t.Fatalf("modified raw evidence accepted: %s", out)
	}

	// missing evidence file
	evMiss := filepath.Join(root, "ev-miss")
	if err := os.MkdirAll(evMiss, 0o755); err != nil {
		t.Fatal(err)
	}
	cpMiss, shaMiss := createTestCheckpoint(t, 1, evMiss, 0, "", []map[string]any{})
	if err := os.Remove(filepath.Join(evMiss, "raw.txt")); err != nil {
		t.Fatal(err)
	}
	if out, err := runCheckpoint(t, "verify", "--stage", "2", "--checkpoint", cpMiss, "--expected-sha", shaMiss,
		"--input-evidence-dir", evMiss,
		"--current", writeTestJSON(t, root, "cur-ident4.json", testIdentity(2)), "--skip-composition"); err == nil {
		t.Fatalf("missing raw evidence accepted: %s", out)
	}

	// stage ordering: stage 3 cannot accept stage 1 checkpoint
	if out, err := runCheckpoint(t, "verify", "--stage", "3", "--checkpoint", cp1, "--expected-sha", sha1,
		"--input-evidence-dir", ev1,
		"--current", writeTestJSON(t, root, "cur-ident5.json", testIdentity(3)), "--skip-composition"); err == nil {
		t.Fatalf("out-of-order checkpoint accepted: %s", out)
	}

	// inconsistent starting composition
	ev2 := filepath.Join(root, "ev2bad")
	if err := os.MkdirAll(ev2, 0o755); err != nil {
		t.Fatal(err)
	}
	cp2, sha2 := createTestCheckpoint(t, 2, ev2, 1, sha1, []map[string]any{{"stage": 1, "sha256": sha1}})
	_ = cp2
	_ = sha2
	badCur := testCurrent(2, 1)
	badCur["composition"].(map[string]any)["starting_composition"].(map[string]any)["policy_sha256"] = strings.Repeat("0", 64)
	if out, err := runCheckpoint(t, "verify", "--stage", "2", "--checkpoint", cp1, "--expected-sha", sha1,
		"--input-evidence-dir", ev1, "--current", writeTestJSON(t, root, "cur-bad.json", badCur)); err == nil {
		t.Fatalf("inconsistent starting composition accepted: %s", out)
	}

	// incomplete mandatory assertions rejected at create
	badBody := testCheckpointBody(1, 0, "", []map[string]any{})
	delete(badBody["mandatory_assertions"].(map[string]any), "stage.no_conflicts")
	badMeta := writeTestJSON(t, root, "bad-meta.json", badBody)
	if out, err := runCheckpoint(t, "create", "--metadata", badMeta, "--evidence-dir", ev1,
		"--output", filepath.Join(root, "bad-cp.json")); err == nil {
		t.Fatalf("incomplete mandatory assertions accepted: %s", out)
	}

	// aggregate rejects missing chain file
	agg := filepath.Join(root, "bad-final.json")
	if out, err := runCheckpoint(t, "aggregate", "--checkpoint", cp1, "--expected-sha", sha1,
		"--chain-dir", filepath.Join(root, "missing-chain"), "--output", agg); err == nil {
		t.Fatalf("aggregate accepted non-stage3 checkpoint: %s", out)
	}
}

func writeTestJSON(t *testing.T, dir, name string, value any) string {
	t.Helper()
	raw, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, name)
	writeTestFile(t, path, string(raw))
	return path
}

func TestP19cStagedWiring(t *testing.T) {
	guest := mustRead(t, "scripts/release-2.4-f12p19c-guest.sh")
	for _, want := range []string{
		"P19C_CONTRACT_ID='r7-f12p19c-staged-v1'",
		"R7_F12P19C_RESTORATION_RESERVE_SECONDS:-120",
		"p19c_stage_verify_input_precheck()",
		"p19c_stage_apply_checkpoint_state()",
		"p19c_stage_verify_starting_composition()",
		"p19c_stage_capture_retained_composition()",
		"p19c_stage_restore_verify()",
		"p19c_stage_finalize()",
		"p19c_stage_exit_trap()",
		"p19c_stage_control_selftest()",
		"p19c_qualify_main()",
		"p19c_qualify_evaluate()",
		"p19c_qualify_finalize()",
		"R7-F12P19C-QUALIFY-VERDICT=",
		"R7-F12P19C-STAGE%s-VERDICT=",
		"p19c_cleanup_trap",
		"p19c_verify_prospective w-full",
		"unload_verified \"$m\"",
		"p19c_load_row \"$id\"",
	} {
		if !strings.Contains(guest, want) {
			t.Fatalf("staged P19c guest lacks %q", want)
		}
	}
	if strings.Contains(guest, "R7-F12P19C-VERDICT=PASS (history configuration") {
		t.Fatal("guest still emits the legacy overall verdict for a single stage")
	}
	orch := mustRead(t, "scripts/release-2.4-r7-diag-tw-selinux-vm.sh")
	for _, want := range []string{
		"R7_F12P19C_STAGE",
		"R7_F12P19C_RESTORATION_RESERVE_SECONDS:-120",
		"F12P19C_INPUT_CHECKPOINT_SHA256",
		"f12p19c-input-stage${prev}.tar.gz",
		"R7-F12P19C-STAGE${F12P19C_STAGE}-VERDICT=",
		"R7-F12P19C-VERDICT=",
		"release-2.4-p19c-checkpoint.py",
	} {
		if !strings.Contains(orch, want) {
			t.Fatalf("staged orchestrator lacks %q", want)
		}
	}
	wf := mustRead(t, ".github/workflows/release-2.4-r7-diag.yml")
	for _, want := range []string{
		"f12p19c_stage:",
		"f12p19c_input_run_id:",
		"f12p19c_input_artifact_name:",
		"f12p19c_input_checkpoint_sha256:",
		"Download F12P19C input checkpoint artifact",
		"R7_F12P19C_STAGE=",
		"R7_SOURCE_COMMIT=",
		"f12p19c-qualify",
	} {
		if !strings.Contains(wf, want) {
			t.Fatalf("staged workflow lacks %q", want)
		}
	}
}

func TestP19cStageControlSelftest(t *testing.T) {
	dir := t.TempDir()
	cmd := exec.Command("bash", "scripts/release-2.4-f12p19c-guest.sh", "--p19c-stage-control-selftest")
	cmd.Env = append(os.Environ(),
		"R7_EVIDENCE_DIR="+filepath.Join(dir, "ev"),
		"F12P19C_STATE_DIR="+filepath.Join(dir, "state"),
	)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("stage control selftest failed: %v\n%s", err, out)
	}
	if !strings.Contains(string(out), "P19C-STAGE-CONTROL-SELFTEST=PASS") {
		t.Fatalf("stage control selftest marker missing:\n%s", out)
	}
}
