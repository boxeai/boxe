package internal_test

import (
	"bufio"
	"bytes"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
)

func repoRoot(t *testing.T) string {
	t.Helper()
	dir, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	for {
		if _, err := os.Stat(filepath.Join(dir, "go.mod")); err == nil {
			return dir
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			t.Fatal("go.mod not found from working directory")
		}
		dir = parent
	}
}

// --- 1. Pure decision packages stay free of I/O ---

var pureDecisionPackages = []string{
	"github.com/boxeai/boxe/internal/pathmatch",
	"github.com/boxeai/boxe/internal/policy",
	"github.com/boxeai/boxe/internal/credentialuri",
	"github.com/boxeai/boxe/internal/spiffeid",
	"github.com/boxeai/boxe/internal/lint",
	"github.com/boxeai/boxe/internal/sandboxbinding",
	"github.com/boxeai/boxe/internal/sandboxrender",
}

var forbiddenIODeps = []string{
	"net/http",
	"os",
	"os/exec",
	"k8s.io/client-go",
	"google.golang.org/grpc",
	"sigs.k8s.io/controller-runtime",
}

func checkPurePackageDeps(pkg string, deps []string) []string {
	var bad []string
	for _, dep := range deps {
		for _, f := range forbiddenIODeps {
			if dep == f || strings.HasPrefix(dep, f+"/") {
				bad = append(bad, fmt.Sprintf("%s imports forbidden I/O package %s", pkg, dep))
				break
			}
		}
	}
	return bad
}

func TestPurePackagesStayFreeOfIO(t *testing.T) {
	args := append([]string{"list", "-f", `{{.ImportPath}} {{join .Imports " "}}`}, pureDecisionPackages...)
	cmd := exec.Command("go", args...)
	cmd.Dir = repoRoot(t)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("go list pure packages: %v\n%s", err, out)
	}
	for _, line := range strings.Split(strings.TrimSpace(string(out)), "\n") {
		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}
		for _, problem := range checkPurePackageDeps(fields[0], fields[1:]) {
			t.Error(problem)
		}
	}
}

// --- 2. agent-sandbox coupling stays behind its three packages ---

func checkAgentSandboxCoupling(repoRelPath, src string) string {
	if strings.HasSuffix(repoRelPath, "_test.go") || !strings.HasSuffix(repoRelPath, ".go") {
		return ""
	}
	allowed := []string{
		"internal/sandboxbinding/",
		"internal/sandboxrender/",
		"internal/sandboxreconcile/",
	}
	for _, prefix := range allowed {
		if strings.HasPrefix(repoRelPath, prefix) {
			return ""
		}
	}
	if strings.Contains(src, "agents.x-k8s.io") {
		return fmt.Sprintf("%s references agents.x-k8s.io outside internal/sandbox{binding,render,reconcile}", repoRelPath)
	}
	return ""
}

func TestAgentSandboxCouplingIsolated(t *testing.T) {
	root := repoRoot(t)
	for _, dir := range []string{"api", "cmd", "internal"} {
		err := filepath.WalkDir(filepath.Join(root, dir), func(path string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
				return err
			}
			b, err := os.ReadFile(path)
			if err != nil {
				return err
			}
			rel, err := filepath.Rel(root, path)
			if err != nil {
				return err
			}
			if msg := checkAgentSandboxCoupling(filepath.ToSlash(rel), string(b)); msg != "" {
				t.Error(msg)
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
}

// --- 3. Strict EgressPolicy decoding everywhere ---

func checkStrictPolicyDecoding(repoRelPath, src string) string {
	if strings.HasSuffix(repoRelPath, "_test.go") || !strings.HasSuffix(repoRelPath, ".go") {
		return ""
	}
	if strings.HasPrefix(repoRelPath, "internal/policy/") || strings.HasPrefix(repoRelPath, "internal/policyfile/") {
		return ""
	}
	if !strings.Contains(src, "EgressPolicy") {
		return ""
	}
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, repoRelPath, src, 0)
	if err != nil {
		return fmt.Sprintf("%s: parse error: %v", repoRelPath, err)
	}
	for _, decl := range f.Decls {
		fn, ok := decl.(*ast.FuncDecl)
		if !ok {
			continue
		}
		var hasEgressPolicy bool
		var badDecode string
		ast.Inspect(fn, func(n ast.Node) bool {
			switch x := n.(type) {
			case *ast.Ident:
				if x.Name == "EgressPolicy" || x.Name == "EgressPolicyList" {
					hasEgressPolicy = true
				}
			case *ast.CallExpr:
				var name string
				switch fun := x.Fun.(type) {
				case *ast.SelectorExpr:
					name = fun.Sel.Name
				case *ast.Ident:
					name = fun.Name
				}
				switch name {
				case "FromUnstructured", "Unmarshal", "UnmarshalStrict":
					badDecode = name
				}
			}
			return true
		})
		if hasEgressPolicy && badDecode != "" {
			return fmt.Sprintf("%s (%s) decodes EgressPolicy directly via %s instead of policy.Decode", repoRelPath, fn.Name.Name, badDecode)
		}
	}
	return ""
}

func TestStrictEgressPolicyDecoding(t *testing.T) {
	root := repoRoot(t)
	for _, dir := range []string{"cmd", "internal"} {
		err := filepath.WalkDir(filepath.Join(root, dir), func(path string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
				return err
			}
			b, err := os.ReadFile(path)
			if err != nil {
				return err
			}
			rel, err := filepath.Rel(root, path)
			if err != nil {
				return err
			}
			if msg := checkStrictPolicyDecoding(filepath.ToSlash(rel), string(b)); msg != "" {
				t.Error(msg)
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
}

// --- 4. NOTICE stays in sync with forked / derived files ---

var (
	noticeFromRe = regexp.MustCompile(`(?:,\s*|\s+)from\s+`)
	noticeTestRe = regexp.MustCompile(`Unmodified test data in ([^,\s]+)`)
)

func parseNoticeFiles(noticeText string) []string {
	var bullets []string
	var cur strings.Builder
	inDerived := false
	for _, raw := range strings.Split(noticeText, "\n") {
		trimmed := strings.TrimSpace(raw)
		if strings.HasPrefix(trimmed, "Derived files") {
			inDerived = true
			continue
		}
		if m := noticeTestRe.FindStringSubmatch(trimmed); m != nil {
			bullets = append(bullets, strings.TrimRight(m[1], "/.,"))
			continue
		}
		if !inDerived {
			continue
		}
		if trimmed == "" || (!strings.HasPrefix(raw, "  ") && strings.HasPrefix(trimmed, "- ")) {
			if cur.Len() > 0 {
				bullets = append(bullets, cur.String())
				cur.Reset()
			}
			if trimmed == "" || !strings.HasPrefix(trimmed, "  ") {
				inDerived = false
			}
			continue
		}
		if strings.HasPrefix(trimmed, "- ") {
			if cur.Len() > 0 {
				bullets = append(bullets, cur.String())
				cur.Reset()
			}
			cur.WriteString(strings.TrimPrefix(trimmed, "- "))
		} else if cur.Len() > 0 {
			cur.WriteByte(' ')
			cur.WriteString(trimmed)
		}
	}
	if cur.Len() > 0 {
		bullets = append(bullets, cur.String())
	}

	var paths []string
	for _, b := range bullets {
		// Top-level directory entry like internal/sigv4/testdata/aws-sig-v4-test-suite
		if !strings.Contains(b, " ") && strings.Contains(b, "/") {
			paths = append(paths, b)
			continue
		}
		head := b
		if loc := noticeFromRe.FindStringIndex(b); loc != nil {
			head = b[:loc[0]]
		}
		head = strings.ReplaceAll(head, " and ", ", ")
		dir := ""
		for _, part := range strings.Split(head, ",") {
			tok := strings.TrimSpace(strings.TrimRight(part, "."))
			if tok == "" {
				continue
			}
			if strings.Contains(tok, "/") {
				dir = filepath.Dir(tok)
				paths = append(paths, tok)
			} else if dir != "" {
				paths = append(paths, filepath.ToSlash(filepath.Join(dir, tok)))
			}
		}
	}
	return paths
}

func checkNoticeSync(noticeText string, derivedFiles, repoFiles []string) []string {
	entries := parseNoticeFiles(noticeText)
	repoSet := make(map[string]bool, len(repoFiles))
	for _, f := range repoFiles {
		repoSet[f] = true
	}

	var problems []string
	for _, entry := range entries {
		if strings.Contains(entry, "*") {
			matched := false
			for _, f := range repoFiles {
				if ok, _ := filepath.Match(entry, f); ok {
					matched = true
					break
				}
			}
			if !matched {
				problems = append(problems, fmt.Sprintf("NOTICE pattern %q matches no files in repo", entry))
			}
			continue
		}
		if !repoSet[entry] {
			problems = append(problems, fmt.Sprintf("NOTICE lists missing path %q", entry))
		}
	}

	for _, df := range derivedFiles {
		covered := false
		for _, entry := range entries {
			if df == entry {
				covered = true
				break
			}
			if strings.Contains(entry, "*") {
				if ok, _ := filepath.Match(entry, df); ok {
					covered = true
					break
				}
			}
		}
		if !covered {
			problems = append(problems, fmt.Sprintf("derived file %q is not recorded in NOTICE", df))
		}
	}
	return problems
}

func TestNoticeMatchesDerivedFiles(t *testing.T) {
	root := repoRoot(t)
	noticeBytes, err := os.ReadFile(filepath.Join(root, "NOTICE"))
	if err != nil {
		t.Fatal(err)
	}

	var derivedFiles, repoFiles []string
	for _, dir := range []string{"internal", "cmd", "tools", "hack", "site", ".github"} {
		err := filepath.WalkDir(filepath.Join(root, dir), func(path string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			rel, err := filepath.Rel(root, path)
			if err != nil {
				return err
			}
			rel = filepath.ToSlash(rel)
			if d.IsDir() {
				if d.Name() == "node_modules" {
					return filepath.SkipDir
				}
				repoFiles = append(repoFiles, rel)
				return nil
			}
			repoFiles = append(repoFiles, rel)

			f, err := os.Open(path)
			if err != nil {
				return err
			}
			defer func() { _ = f.Close() }()
			sc := bufio.NewScanner(f)
			for i := 0; i < 30 && sc.Scan(); i++ {
				if strings.Contains(sc.Text(), "Derived from ") {
					derivedFiles = append(derivedFiles, rel)
					break
				}
			}
			return sc.Err()
		})
		if err != nil {
			t.Fatal(err)
		}
	}

	for _, p := range checkNoticeSync(string(noticeBytes), derivedFiles, repoFiles) {
		t.Error(p)
	}
}

// --- 5. Glossary vocabulary and retired component names in docs ---

var retiredDocTermRe = regexp.MustCompile(`(?i)\b(atespace|atunnel|phantom credential|dummy key|actor jwt|jwt-svid|boxe-podcert|boxe-node|ingresspolicy|boxe-ingress|sandboxpool)\b`)

func checkDocVocabulary(repoRelPath, content string) []string {
	if repoRelPath == "GLOSSARY.md" {
		return nil
	}
	isDesignDecisions := repoRelPath == "docs/dev/design-decisions.md"
	var problems []string
	for i, line := range strings.Split(content, "\n") {
		trimmed := strings.TrimSpace(line)
		if isDesignDecisions && (strings.HasPrefix(trimmed, "- **Rejected:**") || strings.HasPrefix(trimmed, "- **Tradeoffs:**")) {
			continue
		}
		if m := retiredDocTermRe.FindString(line); m != "" {
			problems = append(problems, fmt.Sprintf("%s:%d: uses avoided/retired term %q", repoRelPath, i+1, m))
		}
	}
	return problems
}

func TestDocsVocabulary(t *testing.T) {
	root := repoRoot(t)
	var files []string
	if _, err := os.Stat(filepath.Join(root, "README.md")); err == nil {
		files = append(files, "README.md")
	}
	err := filepath.WalkDir(filepath.Join(root, "docs"), func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(path, ".md") {
			return err
		}
		rel, err := filepath.Rel(root, path)
		if err != nil {
			return err
		}
		files = append(files, filepath.ToSlash(rel))
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	slices.Sort(files)
	for _, rel := range files {
		b, err := os.ReadFile(filepath.Join(root, rel))
		if err != nil {
			t.Fatal(err)
		}
		for _, p := range checkDocVocabulary(rel, string(b)) {
			t.Error(p)
		}
	}
}

// --- 6. Script and Makefile guardrails ---

var kubectlInvokeRe = regexp.MustCompile(`(?:^|[;&|(` + "`" + `"=\s])kubectl\b`)

func joinShellContinuations(content string) []struct {
	lineNum int
	text    string
} {
	rawLines := strings.Split(content, "\n")
	var out []struct {
		lineNum int
		text    string
	}
	for i := 0; i < len(rawLines); i++ {
		start := i + 1
		var buf strings.Builder
		buf.WriteString(rawLines[i])
		for strings.HasSuffix(strings.TrimRight(rawLines[i], " \t\r"), `\`) && i+1 < len(rawLines) {
			i++
			buf.WriteByte(' ')
			buf.WriteString(strings.TrimSpace(rawLines[i]))
		}
		out = append(out, struct {
			lineNum int
			text    string
		}{lineNum: start, text: buf.String()})
	}
	return out
}

func checkScriptGuardrails(repoRelPath, content string) []string {
	var problems []string
	for _, ln := range joinShellContinuations(content) {
		trimmed := strings.TrimSpace(ln.text)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		if strings.HasPrefix(trimmed, "echo ") || strings.HasPrefix(trimmed, "@echo ") {
			continue
		}
		if strings.Contains(trimmed, "kind load") {
			problems = append(problems, fmt.Sprintf("%s:%d: forbidden 'kind load' (use hack/image-push.sh)", repoRelPath, ln.lineNum))
		}
		if kubectlInvokeRe.MatchString(trimmed) &&
			!strings.Contains(trimmed, "--context") &&
			!strings.Contains(trimmed, "kubectl version --client") {
			problems = append(problems, fmt.Sprintf("%s:%d: kubectl call missing --context", repoRelPath, ln.lineNum))
		}
	}
	return problems
}

func TestScriptGuardrails(t *testing.T) {
	root := repoRoot(t)
	targets := []string{"Makefile"}
	matches, err := filepath.Glob(filepath.Join(root, "hack", "*.sh"))
	if err != nil {
		t.Fatal(err)
	}
	for _, m := range matches {
		rel, err := filepath.Rel(root, m)
		if err != nil {
			t.Fatal(err)
		}
		targets = append(targets, filepath.ToSlash(rel))
	}
	for _, rel := range targets {
		b, err := os.ReadFile(filepath.Join(root, rel))
		if err != nil {
			t.Fatal(err)
		}
		for _, p := range checkScriptGuardrails(rel, string(b)) {
			t.Error(p)
		}
	}
}

// --- 7. test/e2e/select.conf validity ---

func TestE2ESelectConfValid(t *testing.T) {
	cmd := exec.Command("bash", filepath.Join(repoRoot(t), "hack/e2e-select.sh"), "--check")
	var out bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &out
	if err := cmd.Run(); err != nil {
		t.Fatalf("hack/e2e-select.sh --check failed: %v\n%s", err, out.String())
	}
}

// --- Negative tests: prove every check catches real past mistakes ---

func TestArchChecksCatchMistakes(t *testing.T) {
	if got := checkPurePackageDeps("internal/policy", []string{"strings", "k8s.io/client-go/kubernetes"}); len(got) == 0 {
		t.Error("checkPurePackageDeps did not catch forbidden client-go dependency")
	}

	if got := checkAgentSandboxCoupling("internal/egress/bad.go", `const g = "agents.x-k8s.io/v1beta1"`); got == "" {
		t.Error("checkAgentSandboxCoupling did not catch agents.x-k8s.io leak")
	}
	if got := checkAgentSandboxCoupling("internal/sandboxbinding/ok.go", `const g = "agents.x-k8s.io"`); got != "" {
		t.Errorf("checkAgentSandboxCoupling rejected allowed package: %s", got)
	}

	if got := checkStrictPolicyDecoding("internal/egress/bad.go", "package egress\nfunc bad() { _ = runtime.DefaultUnstructuredConverter.FromUnstructured(u.Object, &v1alpha1.EgressPolicy{}) }\n"); got == "" {
		t.Error("checkStrictPolicyDecoding did not catch bypassing policy.Decode")
	}

	notice := "- Agent Substrate (https://github.com/agent-substrate/substrate), Apache License 2.0.\n  Derived files:\n  - internal/deleted/old.go, from old.go.\n"
	if got := checkNoticeSync(notice, []string{"internal/new/unlisted.go"}, []string{"internal/new/unlisted.go"}); len(got) != 2 {
		t.Errorf("checkNoticeSync got %v, want 2 problems (missing file + unlisted derived file)", got)
	}

	if got := checkDocVocabulary("docs/guides/egress.md", "The boxe-node daemon uses a phantom credential."); len(got) != 1 {
		t.Errorf("checkDocVocabulary got %v, want 1 problem", got)
	}
	if got := checkDocVocabulary("docs/dev/design-decisions.md", "- **Rejected:** `boxe-podcert`, `SandboxPool`"); len(got) != 0 {
		t.Errorf("checkDocVocabulary rejected allowed historical Rejected line: %v", got)
	}

	if got := checkScriptGuardrails("hack/bad.sh", "kind load docker-image boxe/boxe:dev\nkubectl get pods\n"); len(got) != 2 {
		t.Errorf("checkScriptGuardrails got %v, want 2 problems", got)
	}
}
