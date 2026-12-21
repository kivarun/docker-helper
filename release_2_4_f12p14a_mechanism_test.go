package main

import (
	"os"
	"regexp"
	"strings"
	"testing"
)

// The R7-F12-P14a reference-environment contract: the checked-in
// manifest carries the complete accepted identity (the snapshot
// identity, the repository URL with its repomd digest, the base-policy
// digest target, the package chain identities, the module sets and
// both documented candidate package sets), the guest's identity gate
// consumes it, and the restoration resolves ONLY from the pinned
// repository — otherwise the reproducible-reference-environment
// contract would silently fall back to the rolling repositories.
func TestF12P14AReferenceManifestContract(t *testing.T) {
	manifest, err := os.ReadFile("scripts/release-2.4-reference-env-20261219.manifest")
	if err != nil {
		t.Fatalf("read reference manifest: %v", err)
	}
	m := string(manifest)
	for _, want := range []string{
		"reference.snapshot=20261219",
		"reference.repo.url=https://download.opensuse.org/history/20261219/tumbleweed/repo/oss/",
		"reference.policy.sha256=64d13615dd9dda59d10dd592c5b769a0308166b9ca0aeeab44a7b2837265372c",
		"reference.kernel.release=7.3.9-1-default",
		"reference.modules.product=docker-helper-fifo-rw-constraint,docker_helper",
		"reference.modules.nonproduct=docker-af-alg-deny",
		"reference.packages=selinux-policy=20261215-1.1 selinux-policy-targeted=20261215-1.1 rootlesskit=3.4.0-1.1 slirp4netns=1.3.4-1.3",
	} {
		if !strings.Contains(m, want) {
			t.Fatalf("the reference manifest is missing %q", want)
		}
	}
	if !strings.Contains(m, "reference.repo.repomd.sha256=") {
		t.Fatal("the reference manifest does not pin the repository's repomd digest")
	}

	script, err := os.ReadFile("scripts/release-2.4-f12p14a-guest.sh")
	if err != nil {
		t.Fatalf("read guest script: %v", err)
	}
	s := string(script)
	for _, want := range []string{
		"REF_MANIFEST=\"${F12_REF_MANIFEST:-/tmp/r7-diag/reference-env.manifest}\"",
		"reference_identity_gate",
		"repo_provenance_verify",
		"restore_provision",
		"--repo \"$REF_REPO_ID\"",
		"F12_REFERENCE_ENV",
		"R7-F12P14A-ENVIRONMENT-REJECTED",
		"R7-F12P14A-ENVIRONMENT-UNREACHABLE-REPO",
	} {
		if !strings.Contains(s, want) {
			t.Fatalf("the guest script is missing %q", want)
		}
	}
	// the identity keys the gate compares (the accepted identity, not a
	// subset: the policy digest, the kernel, the builder-chain packages,
	// the module sets and the product chain digests)
	if !strings.Contains(s, "IDENTITY_KEYS='policy.sha256 kernel.release os.id pkg.selinux-policy pkg.selinux-policy-targeted pkg.rootlesskit pkg.slirp4netns modules.product modules.nonproduct candidate.rpm.sha256 pp.sha256 wrapper.sha256 pinned-runtime.sha256'") {
		t.Fatal("the guest identity gate does not compare the full accepted identity key set")
	}
	// the restoration must be pinned-repository-only
	if strings.Contains(s, "--oldpackage --allow-downgrade") && !strings.Contains(s, "--repo \"$REF_REPO_ID\"") {
		t.Fatal("the restoration downgrades without the pinned-repository restriction")
	}
}

// The P14a guest must NOT carry the P14 mutable-content experiment:
// no workload whitelist module, no integrity sampler, no RUN-mutation
// arms — the bounded baseline verification re-measures the accepted
// baselines only.
func TestF12P14ABoundedScope(t *testing.T) {
	s, err := os.ReadFile("scripts/release-2.4-f12p14a-guest.sh")
	if err != nil {
		t.Fatalf("read guest script: %v", err)
	}
	str := string(s)
	for _, bad := range []string{
		"M_SNAPCONT", "snapcont_cil", "load_snapcont_with_review",
		"start_integrity_sampler", "integrity_analyze",
		"p14mut", "f14mut1", "f14mut2", "write_probe", "start_attr_poller",
	} {
		if strings.Contains(str, bad) {
			t.Fatalf("the P14a guest carries the P14-only mechanism %q", bad)
		}
	}
	for _, want := range []string{
		"build_arm f12p14a-baseline both baseline",
		"build_arm f12p14a-fromonly none fromonly",
		"build_arm f12p14a-runattempt none baseline",
		"load_snaptype_set",
		"verify_image f12p14a-baseline",
		"failed to start the child",
	} {
		if !strings.Contains(str, want) {
			t.Fatalf("the P14a guest is missing %q", want)
		}
	}
}

// The unload-order invariant from the P14 regression: every
// allow-bearing module must be removed before V_MIN (the type's
// declarer) or the store rebuild fails to resolve the allow statement.
func TestF12P14UnloadOrderInvariant(t *testing.T) {
	s, err := os.ReadFile("scripts/release-2.4-f12p14-guest.sh")
	if err != nil {
		t.Fatalf("read f12p14 guest script: %v", err)
	}
	str := string(s)
	start := strings.Index(str, "unload_all_diag() {")
	if start < 0 {
		t.Fatal("the f12p14 unload walk is missing")
	}
	line := str[start:]
	end := strings.Index(line, "\n")
	if end < 0 {
		t.Fatal("the unload walk is unterminated")
	}
	line = line[:end]
	if strings.Index(line, "$M_SNAPCONT") > strings.Index(line, "$V_MIN") {
		t.Fatalf("the f12p14 unload walk removes V_MIN before M_SNAPCONT (regression: 'Failed to resolve allow statement' at rebuild): %q", line)
	}
}

// The dispatch wiring: the f12p14a mode must be reachable end to end,
// the manifest must ride along, and the retry policy must honor the
// environment markers.
func TestF12P14AWiring(t *testing.T) {
	orch, err := os.ReadFile("scripts/release-2.4-r7-diag-tw-selinux-vm.sh")
	if err != nil {
		t.Fatalf("read orchestrator: %v", err)
	}
	o := string(orch)
	for _, want := range []string{
		"f12p14a) GUEST_SCRIPT='release-2.4-f12p14a-guest.sh' ;;",
		"R7-F12P(6|6A|7|8|9|10|12|14|14A|14R3|15|17B|17)-VERDICT",
		"export F12P14A_EXPECTED_PP_SHA256=",
		"export F12_REFERENCE_ENV=",
		"export F12_REF_MANIFEST=",
		"release-2.4-reference-env-20261219.manifest",
	} {
		if !strings.Contains(o, want) {
			t.Fatalf("the orchestrator is missing %q", want)
		}
	}
	pol, err := os.ReadFile("scripts/release-2.4-r7-diag-retry-policy.sh")
	if err != nil {
		t.Fatalf("read retry policy: %v", err)
	}
	p := string(pol)
	if !strings.Contains(p, "R7-F12P14A-ENVIRONMENT-REJECTED") {
		t.Fatal("the retry policy does not honor the non-retryable environment rejection marker")
	}
	if !strings.Contains(p, "R7-F12P14A-ENVIRONMENT-UNREACHABLE-REPO") {
		t.Fatal("the retry policy does not honor the retryable repository-outage marker")
	}
	wf, err := os.ReadFile(".github/workflows/release-2.4-r7-diag.yml")
	if err != nil {
		t.Fatalf("read workflow: %v", err)
	}
	w := string(wf)
	for _, want := range []string{
		"inputs.mode != 'f12p14a'",
		"inputs.mode == 'f12p14a'",
		"F12P14A_EXPECTED_PP_SHA256=$REF",
	} {
		if !strings.Contains(w, want) {
			t.Fatalf("the workflow is missing %q", want)
		}
	}
}

// The harness seed list must stay in exact sync with the guest
// summarizer's mandatory-gate list (the same contract the F12-P12 and
// F12-P14 rounds pinned).
func TestF12P14AHarnessSeedlistMatchesMandatoryGates(t *testing.T) {
	guest, err := os.ReadFile("scripts/release-2.4-f12p14a-guest.sh")
	if err != nil {
		t.Fatalf("read guest script: %v", err)
	}
	g := string(guest)
	mstart := strings.Index(g, "for mg in p0.candidate-sha-matches")
	if mstart < 0 {
		t.Fatal("the mandatory-gate list is missing from the guest script")
	}
	mend := strings.Index(g[mstart:], "s4-policy-sha; do")
	if mend < 0 {
		t.Fatal("the mandatory-gate list is unterminated")
	}
	mandatory := strings.Fields(g[mstart : mstart+mend+len("s4-policy-sha")])
	for len(mandatory) > 0 && mandatory[0] != "p0.candidate-sha-matches" {
		mandatory = mandatory[1:]
	}
	gateRe := regexp.MustCompile(`^[a-z0-9][a-z0-9.\-]*[a-z0-9]$`)
	var gates []string
	for _, tok := range mandatory {
		if gateRe.MatchString(tok) {
			gates = append(gates, tok)
		}
	}
	mandatory = gates

	harness, err := os.ReadFile("scripts/release-2.4-f12p6a-harness-regression.sh")
	if err != nil {
		t.Fatalf("read harness: %v", err)
	}
	h := string(harness)
	sstart := strings.Index(h, "run_suite release-2.4-f12p14a-guest.sh")
	if sstart < 0 {
		t.Fatal("the harness does not run the F12-P14A suite")
	}
	send := strings.Index(h[sstart:], "if [ -n \"$FAILED_CASES\" ]; then")
	// the F12-P15 suite follows: bound the extraction at the next
	// suite block so the seed comparison covers only this suite
	if next := strings.Index(h[sstart+1:], "\nrun_suite "); next >= 0 && next+1 < send {
		send = next + 1
	}
	if send < 0 {
		t.Fatal("the harness suite block is unterminated")
	}
	suite := h[sstart : sstart+send]
	suite = strings.NewReplacer("'", "", "\\", "").Replace(suite)
	re := regexp.MustCompile(`(?m)^\s*([a-z0-9][a-z0-9.\-]*[a-z0-9])\s*$`)
	seeded := re.FindAllStringSubmatch(suite, -1)
	seedSet := map[string]bool{}
	for _, m := range seeded {
		seedSet[m[1]] = true
	}
	for _, gte := range mandatory {
		if !seedSet[gte] {
			t.Fatalf("mandatory gate %q is not seeded in the harness F12-P14A suite", gte)
		}
	}
	if len(seedSet) != len(mandatory) {
		t.Fatalf("the harness seed list (%d entries) diverges from the mandatory list (%d entries)", len(seedSet), len(mandatory))
	}
}
