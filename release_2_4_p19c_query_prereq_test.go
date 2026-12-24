package main

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestP19cQueryPrereqValidator(t *testing.T) {
	if _, err := exec.LookPath("python3"); err != nil {
		t.Skip("python3 unavailable")
	}
	dir := t.TempDir()
	mod := filepath.Join(dir, "fake", "setools", "__init__.py")
	if err := os.MkdirAll(filepath.Dir(mod), 0o755); err != nil {
		t.Fatal(err)
	}
	fake := `import json

class Type:
    def __init__(self, name): self.name = name
    def __str__(self): return self.name

class TypeAttribute(Type):
    pass

class ObjClass:
    def __init__(self, name, perms):
        self.name = name
        self.perms = set(perms)
        self.common = type("Common", (), {"perms": []})()
    def __str__(self): return self.name

class TypeQuery:
    def __init__(self, policy, alias_deref=False, **kwargs): self.policy = policy
    def results(self):
        for n in self.policy.types: yield Type(n)

class TypeAttributeQuery:
    def __init__(self, policy, **kwargs): self.policy = policy
    def results(self):
        for n in self.policy.attrs: yield TypeAttribute(n)

class ObjClassQuery:
    def __init__(self, policy, **kwargs): self.policy = policy
    def results(self):
        for n, p in self.policy.classes.items(): yield ObjClass(n, p)

class SELinuxPolicy:
    def __init__(self, path):
        with open(path, encoding="utf-8") as fh: d = json.load(fh)
        self.types = set(d.get("types", []))
        self.attrs = set(d.get("attrs", []))
        self.classes = d.get("classes", {})
`
	if err := os.WriteFile(mod, []byte(fake), 0o644); err != nil {
		t.Fatal(err)
	}
	policyPath := filepath.Join(dir, "policy.json")
	raw, _ := json.Marshal(map[string]any{
		"types": []string{"a_t", "proc_t", "wl_t"},
		"attrs": []string{"domain"},
		"classes": map[string][]string{
			"file":        {"read", "write"},
			"udp_socket":  {"read", "write", "bind", "node_bind"},
			"tcp_socket":  {"read", "write", "bind"},
			"capability":  {},
			"capability2": {},
			"cap_userns":  {},
		},
	})
	if err := os.WriteFile(policyPath, raw, 0o644); err != nil {
		t.Fatal(err)
	}
	okSpecs := filepath.Join(dir, "ok.specs")
	if err := os.WriteFile(okSpecs, []byte(strings.Join([]string{
		"row|a_t|proc_t|file|read",
		"self|a_t|self|file|read,write",
		"attr|domain|proc_t|file|read",
		"multi|wl_t|self|tcp_socket,udp_socket|read,write",
		"types-only|wl_t|||",
	}, "\n")+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("python3", "scripts/release-2.4-p19c-query-prereq.py", "--policy", policyPath, "--specs", okSpecs)
	cmd.Env = append(os.Environ(), "PYTHONPATH="+filepath.Join(dir, "fake"))
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("valid prerequisites rejected: %v\n%s", err, out)
	}
	if strings.Count(string(out), "\tvalidated\t") != 5 {
		t.Fatalf("validated rows missing:\n%s", out)
	}
	badSpecs := filepath.Join(dir, "bad.specs")
	if err := os.WriteFile(badSpecs, []byte(strings.Join([]string{
		"missing-type|no_such_t|proc_t|file|read",
		"invalid-class|a_t|proc_t|no_such_class|read",
		"invalid-perm|a_t|proc_t|file|no_such_perm",
	}, "\n")+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	cmd = exec.Command("python3", "scripts/release-2.4-p19c-query-prereq.py", "--policy", policyPath, "--specs", badSpecs)
	cmd.Env = append(os.Environ(), "PYTHONPATH="+filepath.Join(dir, "fake"))
	out, err = cmd.CombinedOutput()
	if err == nil {
		t.Fatalf("invalid prerequisites accepted:\n%s", out)
	}
	for _, want := range []string{"type-absent", "invalid-class", "invalid-perm"} {
		if !strings.Contains(string(out), want) {
			t.Fatalf("outcome %q missing:\n%s", want, out)
		}
	}
}

func TestP19cBatchCompositionWiring(t *testing.T) {
	raw, err := os.ReadFile("scripts/release-2.4-f12p19c-guest.sh")
	if err != nil {
		t.Fatal(err)
	}
	guest := string(raw)
	for _, want := range []string{
		"write_cil_file_only()",
		"p19c_batch_load_files()",
		"p19c_batch_remove_modules()",
		"p19c_rebuild_composition() {",
		"p19c_unload_p19c() {",
		"p19c_load_row() { # id (individual withdrawal reinstall transition)",
		"unload_verified \"$m\"",
		"p19c_load_row \"$id\"",
		"load_accepted_r3_composition() {",
		"accepted-r3-composition-batch-load",
		"p19c_validate_query_prereqs()",
		"p19c_validate_prospective_query_prereqs",
		"p18_validate_net_query_prereqs",
		"p18_se_query()",
		"p18_se_row_count()",
	} {
		if !strings.Contains(guest, want) {
			t.Fatalf("P19c guest lacks %q", want)
		}
	}
	for _, forbidden := range []string{"refopt-query-engine", "TERuleQuery", "p19c-load_all"} {
		if strings.Contains(guest, forbidden) {
			t.Fatalf("P19c guest must not contain per-query engine %q", forbidden)
		}
	}
	orchRaw, err := os.ReadFile("scripts/release-2.4-r7-diag-tw-selinux-vm.sh")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(orchRaw), "release-2.4-p19c-query-prereq.py") {
		t.Fatal("orchestrator does not transfer the metadata prerequisite validator for f12p19c")
	}
}

func TestP19cBatchCompositionSelftest(t *testing.T) {
	dir := t.TempDir()
	cmd := exec.Command("bash", "scripts/release-2.4-f12p19c-guest.sh", "--p19c-batch-selftest")
	cmd.Env = append(os.Environ(),
		"R7_EVIDENCE_DIR="+filepath.Join(dir, "ev"),
		"F12P19C_STATE_DIR="+filepath.Join(dir, "state"),
	)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("batch composition selftest failed: %v\n%s", err, out)
	}
	if !strings.Contains(string(out), "P19C-BATCH-SELFTEST=PASS") {
		t.Fatalf("batch composition selftest marker missing:\n%s", out)
	}
}
