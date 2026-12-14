package scanner

import (
	"bufio"
	"log"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

// crsExtensions and crsFiles are the configuration and deployment files the
// OWASP Core Rule Set is applied to. CRS describes hostile HTTP traffic, not
// source code: its matches in these files are hints for a reviewer, such as a
// rewrite rule or a default that lets an attack pattern through.
var (
	crsExtensions = []string{".conf", ".config", ".cfg", ".ini", ".yaml", ".yml", ".toml", ".properties", ".tf", ".hcl"}
	crsFiles      = []string{"Dockerfile", "Containerfile", "Caddyfile", ".htaccess"}
	// packageFiles are package manager files with a configuration extension.
	// They record dependencies, not deployment, and hints are not run on them.
	packageFiles = map[string]bool{
		"pnpm-lock.yaml": true, "pnpm-workspace.yaml": true, "Cargo.toml": true,
		"pyproject.toml": true, "poetry.toml": true, "Pipfile.toml": true,
	}
)

// ParseCRSRules traverses the extracted CRS directory and extracts regex patterns.
// It maps CRS SecRules to hint rules for configuration and deployment files;
// see SASTRule.Hint.
func ParseCRSRules(crsDir string) []SASTRule {
	log.Printf("[INFO] Parsing CRS rules from %s", crsDir)
	var rules []SASTRule

	// CRS rules are typically in the 'rules/' subdirectory
	rulesDir := ""
	err := filepath.Walk(crsDir, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return nil
		}
		if info.IsDir() && info.Name() == "rules" {
			rulesDir = path
			return filepath.SkipDir
		}
		return nil
	})

	if err != nil || rulesDir == "" {
		log.Printf("[WARN] CRS rules directory not found in %s", crsDir)
		return nil
	}

	err = filepath.Walk(rulesDir, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return nil
		}
		if !info.IsDir() && strings.HasSuffix(info.Name(), ".conf") {
			rules = append(rules, parseConfFile(path)...)
		}
		return nil
	})

	if err != nil {
		log.Printf("[WARN] Error walking CRS rules: %v", err)
	}

	log.Printf("[INFO] Parsed %d rules from CRS", len(rules))
	return rules
}

// crsAction matches one action of a SecRule, such as msg:'...' or id:932230.
var crsAction = regexp.MustCompile(`(\w+):(?:'([^']*)'|([^,]*))`)

// crsContent names the request and response variables that carry content a
// file can also hold: arguments, paths, bodies and cookies. A rule on another
// variable, such as a multipart header or one named header, tests a property
// of HTTP traffic that a file does not have.
var crsContent = map[string]bool{
	"ARGS": true, "ARGS_NAMES": true, "ARGS_GET": true, "ARGS_POST": true,
	"QUERY_STRING": true, "REQUEST_LINE": true, "REQUEST_URI": true, "REQUEST_URI_RAW": true,
	"REQUEST_FILENAME": true, "REQUEST_BASENAME": true, "REQUEST_BODY": true,
	"REQUEST_COOKIES": true, "REQUEST_COOKIES_NAMES": true, "XML": true, "RESPONSE_BODY": true,
}

// inspectsContent reports whether a SecRule variable list includes a whole
// content variable, not only one selected member or an exclusion.
func inspectsContent(variables string) bool {
	for _, variable := range strings.Split(variables, "|") {
		if strings.HasPrefix(variable, "!") || strings.HasPrefix(variable, "&") {
			continue
		}
		name, selector, _ := strings.Cut(variable, ":")
		if crsContent[name] && (selector == "" || name == "XML") {
			return true
		}
	}
	return false
}

// crsSeverity maps CRS severities to the scanner's.
var crsSeverity = map[string]string{"CRITICAL": "critical", "ERROR": "high", "WARNING": "medium", "NOTICE": "low"}

// crsCWE maps the attack tag of a CRS rule to the weakness it detects.
var crsCWE = map[string]int{
	"attack-rce": 78, "attack-lfi": 22, "attack-rfi": 98, "attack-sqli": 89,
	"attack-xss": 79, "attack-injection-php": 94, "attack-injection-java": 917,
	"attack-fixation": 384, "attack-protocol": 20,
}

// parseConfFile extracts the detection rules of a ModSecurity .conf file.
// A rule may span several lines joined by a trailing backslash. Only rules
// that a match alone triggers are kept: a regular expression operator, a
// message and a severity, the default paranoia level, and no chain to a
// second condition. Initialisation and flow control rules are not
// detections, and a pattern that matches an empty line would flag every line.
func parseConfFile(path string) []SASTRule {
	f, err := os.Open(path)
	if err != nil {
		return nil
	}
	defer f.Close()

	var rules []SASTRule
	var statement strings.Builder
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64*1024), 4*1024*1024)
	flush := func() {
		if rule, ok := parseSecRule(statement.String()); ok {
			rules = append(rules, rule)
		}
		statement.Reset()
	}
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if continued, ok := strings.CutSuffix(line, "\\"); ok {
			statement.WriteString(continued)
			continue
		}
		statement.WriteString(line)
		flush()
	}
	flush()
	return rules
}

// parseSecRule turns one SecRule statement into a hint rule.
func parseSecRule(statement string) (SASTRule, bool) {
	rest, ok := strings.CutPrefix(statement, "SecRule ")
	if !ok {
		return SASTRule{}, false
	}
	variables, _, _ := strings.Cut(strings.TrimSpace(rest), " ")
	if !inspectsContent(variables) {
		return SASTRule{}, false
	}
	operator, rest, ok := quoted(rest)
	if !ok {
		return SASTRule{}, false
	}
	actions, _, ok := quoted(rest)
	if !ok {
		return SASTRule{}, false
	}
	expression, ok := strings.CutPrefix(operator, "@rx ")
	if !ok {
		return SASTRule{}, false
	}

	var id, message, severity, cwe = "", "", "", 20
	paranoia := false
	for _, match := range crsAction.FindAllStringSubmatch(actions, -1) {
		value := match[2] + match[3]
		switch match[1] {
		case "id":
			id = value
		case "msg":
			message = value
		case "severity":
			severity = crsSeverity[strings.ToUpper(value)]
		case "tag":
			paranoia = paranoia || value == "paranoia-level/1"
			if weakness, known := crsCWE[value]; known {
				cwe = weakness
			}
		}
	}
	for _, action := range strings.Split(actions, ",") {
		if action = strings.TrimSpace(action); action == "chain" || action == "nolog" {
			return SASTRule{}, false
		}
	}
	if id == "" || message == "" || severity == "" || !paranoia {
		return SASTRule{}, false
	}
	pattern, err := regexp.Compile(expression)
	if err != nil || pattern.MatchString("") {
		return SASTRule{}, false
	}
	return SASTRule{
		ID:          "CRS-" + id,
		Name:        "OWASP CRS " + id,
		Description: message,
		Severity:    severity,
		CWEs:        []int{cwe},
		Extensions:  crsExtensions,
		Files:       crsFiles,
		Pattern:     pattern,
		Hint:        true,
	}, true
}

// quoted returns the first double-quoted string of s, with its escaped
// quotes restored, and what follows it.
func quoted(s string) (value, rest string, ok bool) {
	start := strings.Index(s, `"`)
	if start < 0 {
		return "", s, false
	}
	var out strings.Builder
	for index := start + 1; index < len(s); index++ {
		switch {
		case s[index] == '\\' && index+1 < len(s) && s[index+1] == '"':
			out.WriteByte('"')
			index++
		case s[index] == '"':
			return out.String(), s[index+1:], true
		default:
			out.WriteByte(s[index])
		}
	}
	return "", s, false
}
