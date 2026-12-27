package compliance

import (
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/jusso-dev/sliprail/internal/config"
)

func framework(t *testing.T, id string) Framework {
	t.Helper()
	f, ok := FrameworkByID(id)
	if !ok {
		t.Fatalf("no framework %q", id)
	}
	return f
}

func packFor(f Framework, m Metrics, refs References) EvidencePack {
	e8, related, gaps := evaluateControls(m, validChain)
	requirements, other := f.arrange(e8, related)
	refs.add(requirements)
	refs.add(other)
	level, result, summary := f.result(requirements)
	return EvidencePack{Framework: f, Requirements: requirements, RelatedControls: other, MaturityLevel: level, Result: result, ResultSummary: summary, Source: f.source(), Gaps: gaps}
}

// Whichever framework is chosen, the same controls are reported with the same status and evidence.
func TestBothFrameworksReportTheSameEvidence(t *testing.T) {
	m := healthyMetrics()
	m.TargetsRequiringApproval--
	byID := func(p EvidencePack) map[string][3]string {
		out := map[string][3]string{}
		for _, c := range slices.Concat(p.Requirements, p.RelatedControls) {
			out[c.ControlID] = [3]string{string(c.Status), c.Evidence, c.Title}
		}
		return out
	}
	e8, asd := packFor(framework(t, ""), m, nil), packFor(framework(t, config.FrameworkASDEssentials), m, nil)
	a, b := byID(e8), byID(asd)
	if len(a) != len(b) || len(a) != len(asd.Requirements)+len(asd.RelatedControls) {
		t.Fatalf("%d controls for the Essential Eight, %d for ASD Essentials", len(a), len(b))
	}
	for id, want := range a {
		if b[id] != want {
			t.Errorf("%s differs: %q and %q", id, want, b[id])
		}
	}
	if !slices.Equal(e8.Gaps, asd.Gaps) {
		t.Errorf("different things to fix: %q and %q", e8.Gaps, asd.Gaps)
	}
}

func TestASDEssentialsReportClaimsNoLevelAndNoAction(t *testing.T) {
	pack := packFor(framework(t, " ASD-Essentials "), healthyMetrics(), nil)
	raw, err := json.Marshal(pack)
	if err != nil {
		t.Fatal(err)
	}
	var page, sheet strings.Builder
	if err := RenderHTML(&page, pack); err != nil {
		t.Fatal(err)
	}
	if err := RenderControlsCSV(&sheet, pack); err != nil {
		t.Fatal(err)
	}
	for name, text := range map[string]string{"JSON": string(raw), "HTML": page.String(), "CSV": sheet.String()} {
		if strings.Contains(text, "Maturity Level") || strings.Contains(text, "Essential Eight") || regexp.MustCompile(`\bML\d|IT\.PRO`).MatchString(text) {
			t.Errorf("the %s has a maturity level, an action, or the other framework in it", name)
		}
	}
	if !strings.Contains(page.String(), "This is not a result for ASD Essentials.") || pack.Result != "19 of 19 met" || !strings.Contains(pack.ResultSummary, "outside Sliprail") {
		t.Errorf("the report must say what it does not cover: %q, %q", pack.Result, pack.ResultSummary)
	}
	if !slices.IsSortedFunc(pack.Requirements, func(a, b ControlAssessment) int { return strings.Compare(a.ControlID, b.ControlID) }) {
		t.Error("the controls are not in order")
	}
	m := healthyMetrics()
	m.TotalTargets, m.TargetsRequiringApproval, m.TargetsWithVaultedCreds = 0, 0, 0
	if got := packFor(framework(t, config.FrameworkASDEssentials), m, nil).Result; got == pack.Result {
		t.Errorf("a server without targets has the same result, %q", got)
	}
}

func TestEssentialEightReportSaysItIsBeingReplaced(t *testing.T) {
	var page strings.Builder
	if err := RenderHTML(&page, packFor(framework(t, config.FrameworkEssentialEight), healthyMetrics(), nil)); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"ASD published ASD Essentials in October 2026", "Met up to Maturity Level 3", "Essential Eight maturity model (November 2023)"} {
		if !strings.Contains(page.String(), want) {
			t.Errorf("the printable report does not say %q", want)
		}
	}
}

func TestReferences(t *testing.T) {
	path := filepath.Join(t.TempDir(), "references.csv")
	write := func(text string) (References, error) {
		t.Helper()
		if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
		return LoadReferences(path)
	}
	// As Excel saves it, with a second number for one control and an empty cell.
	refs, err := write("\ufeffControl,Our number\r\nISM-1507,GRC-12\r\nism-1507, \"GRC-14, part 2\"\r\nISM-1507,GRC-12\r\n# later\r\nISM-1648,\r\nISM-0428,<b>PAM-3</b>,a note\r\n")
	if err != nil {
		t.Fatal(err)
	}
	var page, sheet strings.Builder
	pack := packFor(framework(t, ""), healthyMetrics(), refs)
	if err := RenderHTML(&page, pack); err != nil {
		t.Fatal(err)
	}
	if err := RenderControlsCSV(&sheet, pack); err != nil {
		t.Fatal(err)
	}
	if len(refs) != 2 || !strings.Contains(page.String(), "GRC-12, GRC-14, part 2") || !strings.Contains(sheet.String(), `"GRC-12, GRC-14, part 2"`) {
		t.Errorf("references are missing from the report: %q", refs)
	}
	if strings.Contains(page.String(), "<b>PAM-3") || !strings.Contains(page.String(), "&lt;b&gt;PAM-3") {
		t.Error("a reference must be shown as text")
	}

	for text, want := range map[string]string{
		"ISM-1507,A\nISM-" + "9999,B\n":                  "line 2: \"ISM-",
		"Control,Number\nISM-1507\n":                     "line 2 needs",
		"ISM-1507," + strings.Repeat("x", 81) + "\n":     "longer than 80",
		"ISM-1507,\"open\n":                              "quote",
		strings.Repeat("ISM-1507,A\n", 100_000) + "\n\n": "larger than 1 MB",
	} {
		if _, err := write(text); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%.30q: got %v, want %q", text, err, want)
		}
	}
	if _, err := LoadReferences(path + ".missing"); err == nil {
		t.Error("a file that does not exist must stop the start")
	}
	if refs, err := LoadReferences(""); refs != nil || err != nil {
		t.Errorf("no file: %v, %v", refs, err)
	}
}
