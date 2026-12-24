package main

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestRefoptQueryEngine(t *testing.T) {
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
    def __init__(self, name, perms): self.name = name; self.perms = set(perms)
    def __str__(self): return self.name

class Rule:
    def __init__(self, d):
        self.kind = d.get("kind", "allow")
        self.source = d["source"]
        self.target = d["target"]
        self.tclass = d["tclass"]
        self.perms = set(d["perms"])
        self.conditional = d.get("conditional")
    def __str__(self):
        if self.kind == "allowxperm":
            return "allowxperm %s %s:%s %s;" % (self.source, self.target, self.tclass, " ".join(sorted(self.perms)))
        s = "allow %s %s:%s { %s };" % (self.source, self.target, self.tclass, " ".join(sorted(self.perms)))
        if self.conditional:
            s += " " + self.conditional
        return s

class TERuletype:
    allow = "allow"
    allowxperm = "allowxperm"

class TypeQuery:
    def __init__(self, policy, alias_deref=False, **kwargs):
        self.policy = policy
    def results(self):
        for n in self.policy.types:
            yield Type(n)

class TypeAttributeQuery:
    def __init__(self, policy, **kwargs):
        self.policy = policy
    def results(self):
        for n in self.policy.attrs:
            yield TypeAttribute(n)

class ObjClassQuery:
    def __init__(self, policy, **kwargs):
        self.policy = policy
    def results(self):
        for n, p in self.policy.classes.items():
            yield ObjClass(n, p)

class TERuleQuery:
    def __init__(self, policy, ruletype=None, source=None, source_indirect=True, target=None, target_indirect=True, perms=None, **kwargs):
        self.policy = policy
        self.ruletype = ruletype or []
        self.source = source
        self.target = target
        self.source_indirect = source_indirect
        self.target_indirect = target_indirect
        self.perms = set(perms or [])
        self.tclass = None
    def _match(self, name, actual, members, indirect):
        if name is None:
            return True
        if name == actual:
            return True
        if indirect and name in members and actual in members[name]:
            return True
        return False
    def results(self):
        for r in self.policy.rules:
            if self.ruletype and r.kind not in self.ruletype:
                continue
            if not self._match(self.source, r.source, self.policy.attr_members, self.source_indirect):
                continue
            if not self._match(self.target, r.target, self.policy.attr_members, self.target_indirect):
                continue
            if self.tclass is not None and r.tclass not in self.tclass:
                continue
            if self.perms and not (r.perms & self.perms):
                continue
            yield r

class SELinuxPolicy:
    def __init__(self, path):
        with open(path, encoding="utf-8") as fh:
            d = json.load(fh)
        self.types = d.get("types", [])
        self.attrs = d.get("attrs", [])
        self.classes = d.get("classes", {})
        self.attr_members = d.get("attr_members", {})
        self.rules = [Rule(x) for x in d.get("rules", [])]
`
	if err := os.WriteFile(mod, []byte(fake), 0o644); err != nil {
		t.Fatal(err)
	}
	policyPath := filepath.Join(dir, "policy.json")
	policy := map[string]any{
		"types":        []string{"a_t", "b_t"},
		"attrs":        []string{"domain"},
		"attr_members": map[string][]string{"domain": {"a_t"}},
		"classes":      map[string][]string{"file": {"read", "write", "map"}},
		"rules": []map[string]any{
			{"kind": "allow", "source": "a_t", "target": "b_t", "tclass": "file", "perms": []string{"read"}},
			{"kind": "allow", "source": "a_t", "target": "b_t", "tclass": "file", "perms": []string{"map"}, "conditional": "[ fips_mode ]:True"},
			{"kind": "allowxperm", "source": "a_t", "target": "b_t", "tclass": "file", "perms": []string{"ioctl"}},
		},
	}
	raw, _ := json.Marshal(policy)
	if err := os.WriteFile(policyPath, raw, 0o644); err != nil {
		t.Fatal(err)
	}
	specs := filepath.Join(dir, "queries.spec")
	if err := os.WriteFile(specs, []byte(strings.Join([]string{
		"promotion|match|a_t|b_t|file|read|present",
		"omitted|zero|a_t|b_t|file|write|zero",
		"negative|missing-type|no_such_t|b_t|file|read|zero",
		"negative|invalid-class|a_t|b_t|no_such_class|read|zero",
		"negative|invalid-perm|a_t|b_t|file|no_such_perm|zero",
		"positive|conditional|a_t|b_t|file|map|present",
		"positive|attribute-source|domain|b_t|file|read|present",
	}, "\n")+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	outdir := filepath.Join(dir, "out")
	timings := filepath.Join(dir, "timings.tsv")
	cmd := exec.Command("python3", "scripts/release-2.4-refopt-query-engine.py",
		"--policy", policyPath, "--specs", specs, "--outdir", outdir, "--timings", timings, "--mode", "allow")
	cmd.Env = append(os.Environ(), "PYTHONPATH="+filepath.Join(dir, "fake"))
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("query engine failed: %v\n%s", err, out)
	}
	resRaw, err := os.ReadFile(filepath.Join(outdir, "results.tsv"))
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(string(resRaw)), "\n")
	if len(lines) != 8 {
		t.Fatalf("unexpected results rows: %d\n%s", len(lines), resRaw)
	}
	want := map[string]string{
		"match": "success-match", "zero": "success-zero", "missing-type": "type-absent",
		"invalid-class": "invalid-class", "invalid-perm": "invalid-perm",
		"conditional": "success-match", "attribute-source": "success-match",
	}
	byID := map[string][]string{}
	for _, line := range lines[1:] {
		f := strings.Split(line, "\t")
		byID[f[2]] = f
	}
	for id, outcome := range want {
		f := byID[id]
		if f == nil || f[7] != outcome {
			t.Fatalf("query %q outcome: got %v want %s", id, f, outcome)
		}
	}
	for _, tc := range []struct{ id, file, needle string }{
		{"match", "query-001.txt", "allow a_t b_t:file { read };"},
		{"conditional", "query-006.txt", "[ fips_mode ]:True"},
		{"attribute-source", "query-007.txt", "allow a_t b_t:file { read };"},
	} {
		b, err := os.ReadFile(filepath.Join(outdir, tc.file))
		if err != nil {
			t.Fatalf("%s: %v", tc.id, err)
		}
		if !strings.Contains(string(b), tc.needle) {
			t.Fatalf("%s output %q lacks %q", tc.id, b, tc.needle)
		}
	}
	zero, _ := os.ReadFile(filepath.Join(outdir, "query-002.txt"))
	if len(zero) != 0 {
		t.Fatalf("zero-match query produced output: %q", zero)
	}
	timingRaw, _ := os.ReadFile(timings)
	if strings.Count(string(timingRaw), "policy_load\t") != 1 {
		t.Fatalf("policy was not loaded once: %s", timingRaw)
	}
	// validate-only mode and allowxperm mode
	cmd = exec.Command("python3", "scripts/release-2.4-refopt-query-engine.py",
		"--policy", policyPath, "--specs", specs, "--outdir", filepath.Join(dir, "validate"),
		"--timings", filepath.Join(dir, "validate.tsv"), "--mode", "validate")
	cmd.Env = append(os.Environ(), "PYTHONPATH="+filepath.Join(dir, "fake"))
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("validate mode failed: %v\n%s", err, out)
	}
	cmd = exec.Command("python3", "scripts/release-2.4-refopt-query-engine.py",
		"--policy", policyPath, "--specs", specs, "--outdir", filepath.Join(dir, "xperm"),
		"--timings", filepath.Join(dir, "xperm.tsv"), "--mode", "allowxperm-all")
	cmd.Env = append(os.Environ(), "PYTHONPATH="+filepath.Join(dir, "fake"))
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("allowxperm mode failed: %v\n%s", err, out)
	}
	xb, err := os.ReadFile(filepath.Join(dir, "xperm", "all-allowxperm.txt"))
	if err != nil || !strings.Contains(string(xb), "allowxperm a_t b_t:file ioctl;") {
		t.Fatalf("allowxperm output: %q err=%v", xb, err)
	}
}

func TestRefoptModuleListHelperSelftest(t *testing.T) {
	dir := t.TempDir()
	cmd := exec.Command("bash", "scripts/release-2.4-refpreflight-guest.sh")
	cmd.Env = append(os.Environ(),
		"R7_REF_OPT_MODULE_LIST_SELFTEST=1",
		"R7_EVIDENCE_DIR="+filepath.Join(dir, "ev"),
		"REF_PREFLIGHT_STATE_DIR="+filepath.Join(dir, "state"),
	)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("module-list helper selftest failed: %v\n%s", err, out)
	}
	if !strings.Contains(string(out), "REFOPT-MODULE-LIST-SELFTEST=PASS") {
		t.Fatalf("module-list helper selftest marker missing:\n%s", out)
	}
	raw, err := os.ReadFile("scripts/release-2.4-refpreflight-guest.sh")
	if err != nil {
		t.Fatal(err)
	}
	script := string(raw)
	if !strings.Contains(script, "p19c_opt_module_listed()") {
		t.Fatal("module-list verification helper missing")
	}
	if strings.Contains(script, `semodule -l 2>/dev/null | awk '{print $1}' | grep -qx`) {
		t.Fatal("module-list verification still uses the SIGPIPE-prone pipeline")
	}
}
