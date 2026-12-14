package report

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/fabricatorsltd/euprovguard/pkg/sbom"
	"github.com/fabricatorsltd/euprovguard/pkg/scanner"
)

func renderReports(t *testing.T, data ReportData) (html, text string) {
	t.Helper()
	dir := t.TempDir()
	if err := WriteHTMLReport(data, filepath.Join(dir, "report.html")); err != nil {
		t.Fatal(err)
	}
	if err := WriteTextReportData(data, filepath.Join(dir, "report.txt")); err != nil {
		t.Fatal(err)
	}
	h, err := os.ReadFile(filepath.Join(dir, "report.html"))
	if err != nil {
		t.Fatal(err)
	}
	x, err := os.ReadFile(filepath.Join(dir, "report.txt"))
	if err != nil {
		t.Fatal(err)
	}
	return string(h), string(x)
}

// A project with no recognised manifest must not get a compliant-looking
// checklist.
func TestChecklistFailsWhenNothingWasScanned(t *testing.T) {
	bom := sbom.Generate(nil, sbom.GeneratorOptions{ProjectName: "backend"})
	bom.Metadata.Properties = append(bom.Metadata.Properties, sbom.Property{Name: sbom.PropertyDegraded, Value: "scanner no recognised manifest found in /backend"})
	html, text := renderReports(t, ReportData{ProjectName: "backend", BOM: bom})

	for _, want := range []string{
		"[ FAIL ] Top-level components identified (0: no dependency inventory, scan incomplete)",
		"[ FAIL ] Known vulnerability disclosure (scan incomplete)",
		"Scan:             INCOMPLETE",
		"- scanner no recognised manifest found in /backend",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("text missing %q", want)
		}
	}
	if strings.Contains(text, "[ PASS ] Top-level components") || strings.Contains(text, "[ PASS ] Known vulnerability") {
		t.Error("text passes a check for a project it never inspected")
	}
	for _, want := range []string{"✗ No dependency inventory", "✗ Scan incomplete", "no recognised manifest found in /backend"} {
		if !strings.Contains(html, want) {
			t.Errorf("HTML missing %q", want)
		}
	}
	if strings.Contains(html, "✓ No known CVEs") {
		t.Error("HTML claims no known CVEs for an incomplete scan")
	}
}

func TestChecklistNamesUnresolvedComponents(t *testing.T) {
	bom := sbom.Generate([]scanner.Dependency{
		{Name: "svelte", Constraint: "^5.0.0", Ecosystem: "npm", PURL: "pkg:npm/svelte"},
		{Name: "vite", Version: "6.4.2", Ecosystem: "npm", Locked: true, PURL: "pkg:npm/vite@6.4.2"},
	}, sbom.GeneratorOptions{ProjectName: "frontend"})
	html, text := renderReports(t, ReportData{ProjectName: "frontend", BOM: bom})

	for _, want := range []string{"[ FAIL ] Top-level components identified (2, 1 without a resolved version)", "^5.0.0", "Unresolved:       1"} {
		if !strings.Contains(text, want) {
			t.Errorf("text missing %q", want)
		}
	}
	if !strings.Contains(html, "2 components, 1 without a resolved version") {
		t.Error("HTML does not name the unresolved component")
	}
}

func TestCleanScanPassesAndHintsStandApart(t *testing.T) {
	bom := sbom.Generate([]scanner.Dependency{
		{Name: "vite", Version: "6.4.2", Ecosystem: "npm", Locked: true, PURL: "pkg:npm/vite@6.4.2"},
	}, sbom.GeneratorOptions{ProjectName: "frontend"})
	data := ReportData{
		ProjectName:  "frontend",
		BOM:          bom,
		SASTMetadata: SASTMetadata{Enabled: true},
		Hints:        []scanner.Finding{{RuleID: "CRS-930110", Description: "OWASP CRS 930110: Path Traversal Attack (/../ or /..;/)", File: "deploy/nginx.conf", Line: 12, CWEs: []int{22}, Hint: true}},
	}
	html, text := renderReports(t, data)

	for _, want := range []string{
		"[ PASS ] Top-level components identified (1)",
		"[ PASS ] Known vulnerability disclosure",
		"Scan:             COMPLETE",
		"CONFIGURATION AND DEPLOYMENT HINTS (OWASP CRS)",
		"[HINT] deploy/nginx.conf:12 OWASP CRS 930110: Path Traversal Attack (/../ or /..;/)",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("text missing %q", want)
		}
	}
	for _, want := range []string{"Configuration and Deployment Hints (OWASP CRS)", "deploy/nginx.conf", "CWE-22", "✓ No known CVEs"} {
		if !strings.Contains(html, want) {
			t.Errorf("HTML missing %q", want)
		}
	}
	if strings.Contains(text, "SAST open: 1") {
		t.Error("a hint was counted as a SAST finding")
	}
}

// A complete scan of a project without dependencies has identified them all.
func TestChecklistPassesAProjectWithoutDependencies(t *testing.T) {
	bom := sbom.Generate(nil, sbom.GeneratorOptions{ProjectName: "tool"})
	html, text := renderReports(t, ReportData{ProjectName: "tool", BOM: bom})
	if !strings.Contains(text, "[ PASS ] Top-level components identified (0: the manifests declare none)") {
		t.Error("text fails a complete scan of a project without dependencies")
	}
	if !strings.Contains(html, "✓ 0 components - the manifests declare none") {
		t.Error("HTML fails a complete scan of a project without dependencies")
	}
}
