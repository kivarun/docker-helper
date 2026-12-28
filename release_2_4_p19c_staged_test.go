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

var p19cTestStages = []string{"1a", "1b", "2a", "2b", "3"}

func writeTestFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func testComposition(stage string) map[string]any {
	mods := make([]map[string]any, 0, 22)
	for i := 0; i < 22; i++ {
		mods = append(mods, map[string]any{
			"module":     "m" + string(rune('a'+i)),
			"cil_sha256": strings.Repeat("b", 64),
			"priority":   400,
		})
	}
	dig := map[string]any{}
	if stage == "1a" {
		dig["accepted_r3_policy_sha256"] = strings.Repeat("d", 64)
	} else {
		dig["p19c_full_policy_sha256"] = strings.Repeat("c", 64)
	}
	comp := map[string]any{
		"p19c_base_sha256":       strings.Repeat("1", 64),
		"p19c_candidates_sha256": strings.Repeat("2", 64),
		"full12_sha256":          strings.Repeat("3", 64),
		"cil_inventory": []map[string]any{{
			"name": "p19c_base", "module": "m0", "kind": "p19c_base",
			"sha256": strings.Repeat("b", 64), "priority": 400,
		}},
		"module_priorities":   []map[string]any{{"module": "m0", "priority": 400}},
		"p19c_composition":    mods,
		"composition_digests": dig,
		"accepted_r3_composition": []map[string]any{{
			"module": "r0", "cil_sha256": strings.Repeat("e", 64), "priority": 400,
		}},
	}
	if stage == "2b" || stage == "3" {
		comp["retained_composition"] = map[string]any{
			"rows":          []string{"C-20"},
			"modules":       []map[string]any{{"module": "m0", "cil_sha256": strings.Repeat("b", 64), "priority": 400}},
			"policy_sha256": strings.Repeat("e", 64),
		}
		dig["retained_policy_sha256"] = strings.Repeat("e", 64)
	}
	return comp
}

func testAssertions(stage string) map[string]any {
	names := map[string][]string{
		"1a": {
			"source.identity", "p0.reference_identity", "p0.pure_store_workload_type_absent",
			"p0.pure_store_no_workload_socket_authority", "p0.pure_store_no_forbidden_socket_authority",
			"p0.policy_sha_base", "a.composition_policy_sha", "a.canonical_build_rc",
			"a.canonical_image_verified", "a.canonical_image_user", "stage.no_mismatch", "stage.no_conflicts",
		},
		"1b": {
			"input_checkpoint_verified", "b.starting_composition_verified", "b.prospective_policy_sha",
			"b.c11_negative_control_reproduced", "c.corrected_build_rc", "c.corrected_image_verified",
			"c.prospective_policy_sha_matches_b", "c.c11_absent_on_corrected", "c.failure_control_reproduced",
			"stage.no_mismatch", "stage.no_conflicts",
		},
		"2a": {
			"input_checkpoint_verified", "w.starting_composition_verified", "w.full_build_rc",
			"w.first_10_arms_complete", "w.individual_withdrawal_transitions_first10",
			"stage.no_mismatch", "stage.no_conflicts",
		},
		"2b": {
			"input_checkpoint_verified", "w.starting_composition_verified", "w.remaining_11_arms_complete",
			"w.individual_withdrawal_transitions_remaining11", "w.full_withdrawal_ledger_complete",
			"w.kept_composition_policy_sha", "w.kept_build_rc", "w.status_success",
			"stage.no_mismatch", "stage.no_conflicts",
		},
		"3": {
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

func testState(stage string) map[string]any {
	hex := func() string { return strings.Repeat("a", 64) }
	common := map[string]any{
		"policy_sha_base": hex(), "base_modules_sha256": hex(),
		"accepted_r3_policy_sha256": hex(),
	}
	addCommon := func(extra map[string]any) map[string]any {
		out := map[string]any{}
		for k, v := range common {
			out[k] = v
		}
		for k, v := range extra {
			out[k] = v
		}
		return out
	}
	switch stage {
	case "1a":
		return addCommon(map[string]any{
			"baseline_rpm_sha256": hex(), "baseline_binary_sha256": hex(),
		})
	case "1b":
		return addCommon(map[string]any{
			"p19c_b_prospective_policy_sha": hex(), "p19c_c_prospective_policy_sha": hex(),
			"candidate_binary_sha256": hex(), "baseline_rpm_sha256": hex(),
			"baseline_binary_sha256": hex(), "c_status": "success",
		})
	case "2a":
		return addCommon(map[string]any{
			"p19c_b_prospective_policy_sha": hex(), "p19c_c_prospective_policy_sha": hex(),
			"candidate_binary_sha256": hex(), "c_status": "success",
			"w_completed_arms": "A-02,A-03", "w_ledger_rows": "A-02\t0\tnone\tredundant",
			"w_kept_rows": "none", "w_removable_rows": "A-02", "w_conditional_rows": "none",
		})
	case "2b":
		return addCommon(map[string]any{
			"p19c_b_prospective_policy_sha": hex(), "p19c_c_prospective_policy_sha": hex(),
			"candidate_binary_sha256": hex(), "c_status": "success",
			"w_completed_arms": "A-02,A-03", "w_ledger_rows": "A-02\t0\tnone\tredundant",
			"kept_rows": "C-20\nC-21", "w_kept_policy_sha256": strings.Repeat("e", 64),
			"w_status": "success",
		})
	default:
		return addCommon(map[string]any{
			"p19c_b_prospective_policy_sha": hex(), "p19c_c_prospective_policy_sha": hex(),
			"candidate_binary_sha256": hex(), "final_policy_sha": testPolicySHA,
			"kept_rows": "C-20", "w_status": "success", "c_status": "success",
		})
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

func testIdentity(stage string) map[string]any {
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

func testCheckpointBody(stage, inputStage, inputSHA string, lineage []map[string]any) map[string]any {
	ic := map[string]any{"stage": "none", "sha256": "none", "path": "none"}
	if stage != "1a" {
		ic = map[string]any{
			"stage": inputStage, "sha256": inputSHA,
			"path": "p19c-checkpoint-stage" + inputStage + ".json",
		}
	}
	body := testIdentity(stage)
	body["schema"] = "r7-f12p19c-checkpoint/v2"
	body["stage_name"] = map[string]string{
		"1a": "P0/A", "1b": "B/C", "2a": "W arms 1-10",
		"2b": "W arms 11-21 + retained", "3": "V/Z",
	}[stage]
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

func createTestCheckpoint(t *testing.T, stage, ev, inputStage, inputSHA string, lineage []map[string]any) (string, string) {
	t.Helper()
	writeTestFile(t, filepath.Join(ev, "assessment.txt"), "assertions\n")
	writeTestFile(t, filepath.Join(ev, "raw.txt"), "raw\n")
	meta := filepath.Join(t.TempDir(), "metadata.json")
	raw, err := json.Marshal(testCheckpointBody(stage, inputStage, inputSHA, lineage))
	if err != nil {
		t.Fatal(err)
	}
	writeTestFile(t, meta, string(raw))
	cp := filepath.Join(ev, "p19c-checkpoint-stage"+stage+".json")
	out, err := runCheckpoint(t, "create", "--metadata", meta, "--evidence-dir", ev, "--output", cp)
	if err != nil {
		t.Fatalf("create stage %s failed: %v\n%s", stage, err, out)
	}
	shaRaw, err := os.ReadFile(cp + ".sha256")
	if err != nil {
		t.Fatal(err)
	}
	return cp, strings.Fields(string(shaRaw))[0]
}

func testCurrent(stage, inputStage string) map[string]any {
	cur := testIdentity(stage)
	prevComp := testComposition(inputStage)
	switch stage {
	case "1b":
		cur["composition"] = map[string]any{"starting_composition": map[string]any{
			"modules":       prevComp["p19c_composition"],
			"policy_sha256": strings.Repeat("c", 64),
		}}
	case "2a", "2b":
		cur["composition"] = map[string]any{"starting_composition": map[string]any{
			"modules":       prevComp["p19c_composition"],
			"policy_sha256": prevComp["composition_digests"].(map[string]any)["p19c_full_policy_sha256"],
		}}
	case "3":
		retained := prevComp["retained_composition"].(map[string]any)
		cur["composition"] = map[string]any{"starting_composition": retained}
	}
	return cur
}

func TestP19cCheckpointChainAndAggregate(t *testing.T) {
	root := t.TempDir()
	type chainState struct {
		ev      string
		cp      string
		sha     string
		lineage []map[string]any
	}
	var chain []chainState
	for i, stage := range p19cTestStages {
		ev := filepath.Join(root, "ev-"+stage)
		inputStage, inputSHA := "", ""
		lineage := []map[string]any{}
		if i > 0 {
			prev := chain[i-1]
			inputStage, inputSHA = p19cTestStages[i-1], prev.sha
			lineage = append([]map[string]any{}, prev.lineage...)
			lineage = append(lineage, map[string]any{"stage": inputStage, "sha256": inputSHA})
			chainDir := filepath.Join(ev, "p19c-checkpoint-chain")
			for _, entry := range prev.lineage {
				src := filepath.Join(prev.ev, "p19c-checkpoint-chain", "stage"+entry["stage"].(string)+".json")
				writeTestFile(t, filepath.Join(chainDir, "stage"+entry["stage"].(string)+".json"), mustRead(t, src))
			}
			writeTestFile(t, filepath.Join(chainDir, "stage"+inputStage+".json"), mustRead(t, prev.cp))
			cur := writeTestJSON(t, root, "current-"+stage+".json", testCurrent(stage, inputStage))
			out, err := runCheckpoint(t, "verify", "--stage", stage, "--checkpoint", prev.cp, "--expected-sha", prev.sha,
				"--input-evidence-dir", prev.ev, "--chain-dir", filepath.Join(prev.ev, "p19c-checkpoint-chain"), "--current", cur)
			if err != nil {
				t.Fatalf("verify stage %s failed: %v\n%s", stage, err, out)
			}
		}
		cp, sha := createTestCheckpoint(t, stage, ev, inputStage, inputSHA, lineage)
		chain = append(chain, chainState{ev: ev, cp: cp, sha: sha, lineage: lineage})
	}
	last := chain[len(chain)-1]
	agg := filepath.Join(root, "final.json")
	out, err := runCheckpoint(t, "aggregate", "--checkpoint", last.cp, "--expected-sha", last.sha,
		"--chain-dir", filepath.Join(last.ev, "p19c-checkpoint-chain"), "--output", agg)
	if err != nil {
		t.Fatalf("aggregate failed: %v\n%s", err, out)
	}
	var verdict map[string]any
	b, _ := os.ReadFile(agg)
	if err := json.Unmarshal(b, &verdict); err != nil {
		t.Fatal(err)
	}
	if verdict["result"] != "PASS" || verdict["lineage_count"] != float64(5) {
		t.Fatalf("final verdict not five-stage PASS: %v", verdict)
	}
	brokenChain := filepath.Join(root, "broken-chain")
	writeTestFile(t, filepath.Join(brokenChain, "stage1a.json"), mustRead(t, chain[0].cp))
	badAgg := filepath.Join(root, "broken-final.json")
	if out, err := runCheckpoint(t, "aggregate", "--checkpoint", last.cp, "--expected-sha", last.sha,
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
	ev1 := filepath.Join(root, "ev1a")
	cp1, sha1 := createTestCheckpoint(t, "1a", ev1, "", "", []map[string]any{})

	meta := filepath.Join(root, "dup.json")
	raw, _ := json.Marshal(testCheckpointBody("1a", "", "", []map[string]any{}))
	writeTestFile(t, meta, string(raw))
	if out, err := runCheckpoint(t, "create", "--metadata", meta, "--evidence-dir", ev1, "--output", cp1); err == nil {
		t.Fatalf("duplicate checkpoint output accepted: %s", out)
	}

	cur1b := writeTestJSON(t, root, "cur-1b-ident.json", testIdentity("1b"))
	if out, err := runCheckpoint(t, "verify", "--stage", "1b", "--checkpoint", cp1,
		"--expected-sha", strings.Repeat("0", 64), "--input-evidence-dir", ev1,
		"--current", cur1b, "--skip-composition"); err == nil {
		t.Fatalf("modified checkpoint digest accepted: %s", out)
	}

	cpNoSha2 := filepath.Join(root, "ev-nosha", "p19c-checkpoint-stage1a.json")
	writeTestFile(t, cpNoSha2, mustRead(t, cp1))
	if out, err := runCheckpoint(t, "verify", "--stage", "1b", "--checkpoint", cpNoSha2, "--expected-sha", sha1,
		"--input-evidence-dir", filepath.Dir(cpNoSha2), "--current", cur1b, "--skip-composition"); err == nil {
		t.Fatalf("missing companion digest accepted: %s", out)
	}

	evMod := filepath.Join(root, "ev-mod")
	cpMod, shaMod := createTestCheckpoint(t, "1a", evMod, "", "", []map[string]any{})
	writeTestFile(t, filepath.Join(evMod, "raw.txt"), "tampered\n")
	if out, err := runCheckpoint(t, "verify", "--stage", "1b", "--checkpoint", cpMod, "--expected-sha", shaMod,
		"--input-evidence-dir", evMod, "--current", cur1b, "--skip-composition"); err == nil {
		t.Fatalf("modified raw evidence accepted: %s", out)
	}

	evMiss := filepath.Join(root, "ev-miss")
	cpMiss, shaMiss := createTestCheckpoint(t, "1a", evMiss, "", "", []map[string]any{})
	if err := os.Remove(filepath.Join(evMiss, "raw.txt")); err != nil {
		t.Fatal(err)
	}
	if out, err := runCheckpoint(t, "verify", "--stage", "1b", "--checkpoint", cpMiss, "--expected-sha", shaMiss,
		"--input-evidence-dir", evMiss, "--current", cur1b, "--skip-composition"); err == nil {
		t.Fatalf("missing raw evidence accepted: %s", out)
	}

	if out, err := runCheckpoint(t, "verify", "--stage", "2a", "--checkpoint", cp1, "--expected-sha", sha1,
		"--input-evidence-dir", ev1, "--current", writeTestJSON(t, root, "cur-2a.json", testIdentity("2a")),
		"--skip-composition"); err == nil {
		t.Fatalf("out-of-order checkpoint accepted: %s", out)
	}

	badCur := testCurrent("1b", "1a")
	badCur["composition"].(map[string]any)["starting_composition"].(map[string]any)["modules"] =
		[]map[string]any{{"module": "wrong", "cil_sha256": strings.Repeat("0", 64), "priority": 400}}
	if out, err := runCheckpoint(t, "verify", "--stage", "1b", "--checkpoint", cp1, "--expected-sha", sha1,
		"--input-evidence-dir", ev1, "--current", writeTestJSON(t, root, "cur-bad.json", badCur)); err == nil {
		t.Fatalf("inconsistent starting composition accepted: %s", out)
	}

	badBody := testCheckpointBody("1a", "", "", []map[string]any{})
	delete(badBody["mandatory_assertions"].(map[string]any), "stage.no_conflicts")
	badMeta := writeTestJSON(t, root, "bad-meta.json", badBody)
	if out, err := runCheckpoint(t, "create", "--metadata", badMeta, "--evidence-dir", ev1,
		"--output", filepath.Join(root, "bad-cp.json")); err == nil {
		t.Fatalf("incomplete mandatory assertions accepted: %s", out)
	}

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
		"1a|1b|2a|2b|3",
		"p19c_stage_prev()",
		"p19c_phase_w_full()",
		"p19c_phase_w_remaining()",
		"P19C_W_FIRST10_IDS=(A-02 A-03 B-01 B-02 B-03 C-06 C-08 C-09 C-10 C-13)",
		"P19C_W_REMAINING_IDS=(C-15 C-17 C-19 C-20 C-21 C-22 C-23 C-24 C-27 C-28 C-29)",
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
		"stage_name\": {\"1a\": \"P0/A\"",
	} {
		if !strings.Contains(guest, want) {
			t.Fatalf("staged P19c guest lacks %q", want)
		}
	}
	if strings.Contains(guest, "R7-F12P19C-VERDICT=PASS (history configuration") {
		t.Fatal("guest still emits the legacy overall verdict for a single stage")
	}
	installStart := strings.Index(guest, "p19c_install_candidate() {")
	installEnd := strings.Index(guest[installStart:], "\np19c_record_state_root() {")
	if installStart < 0 || installEnd < 0 {
		t.Fatal("guest install function boundaries not found")
	}
	installBody := guest[installStart : installStart+installEnd]
	initAt := strings.Index(installBody, "/usr/bin/docker-helper init --allowed-root")
	startAt := strings.Index(installBody, `systemctl start "$MAIN_UNIT"`)
	if initAt < 0 || startAt < 0 || initAt > startAt {
		t.Fatal("first-install candidate install must initialize /var/lib/docker-helper before service start")
	}
	orch := mustRead(t, "scripts/release-2.4-r7-diag-tw-selinux-vm.sh")
	for _, want := range []string{
		"R7_F12P19C_STAGE:-1a",
		"f12p19c_stage_prev()",
		"1a|1b|2a|2b|3",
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
		"default: '1a'",
		"f12p19c_input_run_id:",
		"f12p19c_input_artifact_name:",
		"f12p19c_input_checkpoint_sha256:",
		"Download F12P19C input checkpoint artifact",
		"R7_F12P19C_STAGE=",
		"R7_SOURCE_COMMIT=",
		"f12p19c-qualify",
		"Verify F12P19C staged candidate identities",
		"47fed41ae323e35f89c5bfc42a484efda1cbe147e390c3b02d2554006fa56b1f",
		"0df06f49225e2ba25402b7adbdd6926fe404e66ea8ff511a2a2ad26b8516ebc9",
	} {
		if !strings.Contains(wf, want) {
			t.Fatalf("staged workflow lacks %q", want)
		}
	}
	verifyAt := strings.Index(wf, "Verify F12P19C staged candidate identities")
	runAt := strings.Index(wf, "Run the SELinux Tumbleweed VM diagnosis")
	if verifyAt < 0 || runAt < 0 || verifyAt > runAt {
		t.Fatal("candidate identity verification must precede VM provisioning")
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
