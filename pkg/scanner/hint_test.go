package scanner

import (
	"regexp"
	"testing"
)

// CRS describes hostile HTTP traffic: its rules run on configuration and
// deployment files only, and their matches come back as hints whatever the
// severity filter applied to code findings.
func TestHintRulesRunOnDeploymentFilesOnly(t *testing.T) {
	root := writeFiles(t, map[string]string{
		"deploy/nginx.conf": "location ~ \\.bak$ { allow all; }\n",
		"Dockerfile":        "COPY site.bak /srv/\n",
		".htaccess":         "RewriteRule ^(.*)\\.bak$ - [L]\n",
		"main.go":           "package main // site.bak\n",
		"notes.md":          "site.bak\n",
		"pnpm-lock.yaml":    "  site.bak:\n",
	})
	rule := SASTRule{
		ID:         "CRS-920440",
		Name:       "CRS Pattern",
		Severity:   "medium",
		Extensions: crsExtensions,
		Files:      crsFiles,
		Pattern:    regexp.MustCompile(`\.bak`),
		Hint:       true,
	}
	findings, _ := ScanSAST(root, 1, []SASTRule{rule}, nil)

	files := make(map[string]bool)
	for _, finding := range findings {
		if finding.RuleID != rule.ID {
			continue
		}
		if !finding.Hint || finding.ToolName != "OWASP CRS" {
			t.Errorf("a CRS match is not reported as a hint: %+v", finding)
		}
		files[finding.File] = true
	}
	for _, want := range []string{"deploy/nginx.conf", "Dockerfile", ".htaccess"} {
		if !files[want] {
			t.Errorf("no hint for %s: %v", want, files)
		}
	}
	for _, unwanted := range []string{"main.go", "notes.md", "pnpm-lock.yaml"} {
		if files[unwanted] {
			t.Errorf("a CRS rule ran on %s", unwanted)
		}
	}
}

// Only detection rules become hints: a rule split over continuation lines
// keeps its id, message and severity, while initialisation, chained,
// unlogged and higher paranoia rules, and patterns that match any line, are
// left out.
func TestParseConfFileKeepsDetectionRulesOnly(t *testing.T) {
	root := writeFiles(t, map[string]string{"rules/REQUEST-930-APPLICATION-ATTACK-LFI.conf": `
SecRule TX:DETECTION_PARANOIA_LEVEL "@lt 1" "id:930011,phase:1,pass,nolog,skipAfter:END"
SecRule REQUEST_URI "@rx (?:/|\x5c)\.\.(?:/|\x5c)" \
    "id:930110,\
    phase:2,\
    block,\
    msg:'Path Traversal Attack (/../ or /..;/)',\
    tag:'attack-lfi',\
    tag:'paranoia-level/1',\
    severity:'CRITICAL'"
SecRule ARGS "@rx ^.*$" "id:901001,phase:1,block,msg:'Anything',tag:'paranoia-level/1',severity:'CRITICAL'"
SecRule ARGS "@rx \"quoted\"" "id:930120,phase:2,block,chain,msg:'Chained',tag:'paranoia-level/1',severity:'CRITICAL'"
SecRule ARGS "@rx etc/shadow" "id:930130,phase:2,block,msg:'Paranoid',tag:'paranoia-level/2',severity:'CRITICAL'"
SecRule ARGS "@pm passwd" "id:930140,phase:2,block,msg:'Phrase match',tag:'paranoia-level/1',severity:'CRITICAL'"
SecRule MULTIPART_PART_HEADERS "@rx [^!-~]" "id:922130,phase:2,block,msg:'Multipart header',tag:'paranoia-level/1',severity:'CRITICAL'"
SecRule REQUEST_HEADERS:X-Filename "@rx \.php$" "id:932180,phase:2,block,msg:'Upload name',tag:'paranoia-level/1',severity:'CRITICAL'"
`})
	rules := ParseCRSRules(root)
	if len(rules) != 1 {
		t.Fatalf("rules = %+v, want 930110 alone", rules)
	}
	rule := rules[0]
	if rule.ID != "CRS-930110" || rule.Description != "Path Traversal Attack (/../ or /..;/)" ||
		rule.Severity != "critical" || len(rule.CWEs) != 1 || rule.CWEs[0] != 22 || !rule.Hint {
		t.Fatalf("rule = %+v", rule)
	}
	if !rule.Pattern.MatchString("proxy_pass http://backend/../etc/passwd;") {
		t.Fatal("the pattern of a continued rule was not kept whole")
	}
}
