package vuln

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"
)

// OSV_API_URL is the OSV.dev batch query endpoint.
const OSV_API_URL = "https://api.osv.dev/v1/query"

// OSV_HTTP_TIMEOUT is the per-request HTTP timeout for OSV queries.
const OSV_HTTP_TIMEOUT = 10 * time.Second

// osvQueryRequest is the POST body sent to the OSV /v1/query endpoint.
type osvQueryRequest struct {
	Package struct {
		Name      string `json:"name"`
		Ecosystem string `json:"ecosystem"`
	} `json:"package"`
	// Version is always set: without it OSV returns every advisory of the
	// package, whatever version is installed.
	Version string `json:"version"`
}

// osvVuln is a single vulnerability record returned by OSV.
type osvVuln struct {
	ID      string   `json:"id"`
	Aliases []string `json:"aliases"`
	Details string   `json:"details"`
	// DatabaseSpecific contains GHSA-level severity labels (CRITICAL/HIGH/MODERATE/LOW).
	DatabaseSpecific struct {
		Severity string `json:"severity"`
	} `json:"database_specific"`
	// Affected lists the affected packages and the version ranges that say
	// where each fix landed.
	Affected []osvAffected `json:"affected"`
}

// osvAffected is one affected package of an OSV record.
type osvAffected struct {
	Package struct {
		Name      string `json:"name"`
		Ecosystem string `json:"ecosystem"`
	} `json:"package"`
	Ranges []struct {
		Type   string `json:"type"`
		Events []struct {
			Introduced string `json:"introduced"`
			Fixed      string `json:"fixed"`
		} `json:"events"`
	} `json:"ranges"`
}

// osvQueryResponse is the top-level OSV /v1/query response envelope.
type osvQueryResponse struct {
	Vulns []osvVuln `json:"vulns"`
}

// osvEcosystem maps internal ecosystem tags to OSV identifiers.
func osvEcosystem(dep Dependency) string {
	switch strings.ToLower(dep.Ecosystem) {
	case "go":
		return "Go"
	case "npm":
		return "npm"
	case "pypi":
		return "PyPI"
	case "cargo":
		return "crates.io"
	case "nuget":
		return "NuGet"
	case "vcpkg", "conan":
		// No OSV coverage for C/C++ package managers - include in SBOM but skip vuln scan
		return ""
	default:
		return ""
	}
}

// osvVersion normalizes a dependency version for the OSV query.
func osvVersion(dep Dependency) string {
	ver := dep.Version
	if strings.ToLower(dep.Ecosystem) == "go" {
		ver = strings.TrimPrefix(ver, "v")
		if idx := strings.Index(ver, "+"); idx != -1 {
			ver = ver[:idx]
		}
	}
	return ver
}

// Supported reports whether OSV publishes advisories for the ecosystem.
func Supported(ecosystem string) bool {
	return osvEcosystem(Dependency{Ecosystem: ecosystem}) != ""
}

// Matchable reports whether dep can be matched against OSV: its ecosystem
// has advisories there and it names one exact version.
func Matchable(dep Dependency) bool {
	return Supported(dep.Ecosystem) && dep.Version != ""
}

// QueryOSV fetches vulnerabilities from OSV.dev. A dependency without a
// version is never queried: every advisory of the package would come back.
func QueryOSV(dep Dependency) ([]osvVuln, error) {
	eco := osvEcosystem(dep)
	if eco == "" || dep.Version == "" {
		return nil, nil
	}

	var req osvQueryRequest
	req.Package.Name = dep.Name
	req.Package.Ecosystem = eco
	req.Version = osvVersion(dep)

	body, err := json.Marshal(req)
	if err != nil {
		return nil, fmt.Errorf("vuln.QueryOSV marshal: %w", err)
	}

	client := &http.Client{Timeout: OSV_HTTP_TIMEOUT}
	resp, err := client.Post(OSV_API_URL, "application/json", bytes.NewReader(body))
	if err != nil {
		return nil, fmt.Errorf("vuln.QueryOSV request: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("vuln.QueryOSV HTTP %d", resp.StatusCode)
	}

	data, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, fmt.Errorf("vuln.QueryOSV read: %w", err)
	}

	var qr osvQueryResponse
	if err := json.Unmarshal(data, &qr); err != nil {
		return nil, fmt.Errorf("vuln.QueryOSV parse: %w", err)
	}

	var result []osvVuln
	for _, v := range qr.Vulns {
		for _, a := range v.Aliases {
			if strings.HasPrefix(a, "CVE-") {
				result = append(result, v)
				break
			}
		}
	}
	return result, nil
}

// ExtractCVEFromOSV returns the first CVE alias from an OSV record.
func ExtractCVEFromOSV(v osvVuln) string {
	for _, a := range v.Aliases {
		if strings.HasPrefix(a, "CVE-") {
			return a
		}
	}
	return v.ID
}

// osvSeverityToFloat maps OSV severity labels to CVSS scores.
func osvSeverityToFloat(sev string) float64 {
	switch strings.ToUpper(sev) {
	case "CRITICAL":
		return 9.0
	case "HIGH":
		return 7.5
	case "MODERATE", "MEDIUM":
		return 5.5
	case "LOW":
		return 2.0
	default:
		return 5.0
	}
}

// fixedVersion returns the first release that fixes v for dep: the fixed
// event closing the affected range that contains the installed version, or
// failing that the lowest fix above it. It is empty when OSV records none.
func fixedVersion(v osvVuln, dep Dependency) string {
	installed := osvVersion(dep)
	var inRange, above string
	for _, affected := range v.Affected {
		if !strings.EqualFold(affected.Package.Ecosystem, osvEcosystem(dep)) ||
			normalizeName(affected.Package.Name, dep.Ecosystem) != normalizeName(dep.Name, dep.Ecosystem) {
			continue
		}
		for _, r := range affected.Ranges {
			if r.Type == "GIT" {
				continue
			}
			introduced := "0"
			for _, event := range r.Events {
				if event.Introduced != "" {
					introduced = event.Introduced
				}
				if event.Fixed == "" {
					continue
				}
				if CompareVersions(installed, event.Fixed) >= 0 {
					continue
				}
				if CompareVersions(installed, introduced) >= 0 && (inRange == "" || CompareVersions(event.Fixed, inRange) < 0) {
					inRange = event.Fixed
				}
				if above == "" || CompareVersions(event.Fixed, above) < 0 {
					above = event.Fixed
				}
			}
		}
	}
	if inRange != "" {
		return inRange
	}
	return above
}

// normalizeName compares package names as their registry does: PyPI treats
// "-", "_" and "." alike, and every supported registry ignores case except Go.
func normalizeName(name, ecosystem string) string {
	switch strings.ToLower(ecosystem) {
	case "go":
		return name
	case "pypi":
		return strings.NewReplacer("_", "-", ".", "-").Replace(strings.ToLower(name))
	default:
		return strings.ToLower(name)
	}
}

// CompareVersions orders two version strings as the registries supported
// here release them: dot separated numbers compared numerically, a
// pre-release ("-rc.1", "rc1", "a2", ".dev3") before its release, and a
// post-release (".post1") after it. It returns -1, 0 or 1.
func CompareVersions(a, b string) int {
	ra, pa := splitRelease(a)
	rb, pb := splitRelease(b)
	for index := 0; index < len(ra) || index < len(rb); index++ {
		var x, y int
		if index < len(ra) {
			x = ra[index]
		}
		if index < len(rb) {
			y = rb[index]
		}
		if x != y {
			if x < y {
				return -1
			}
			return 1
		}
	}
	return compareSuffix(pa, pb)
}

// splitRelease separates the numeric release of a version from the suffix
// after it, dropping a "v" prefix and build metadata.
func splitRelease(version string) ([]int, string) {
	version = strings.TrimPrefix(strings.TrimSpace(version), "v")
	if idx := strings.Index(version, "+"); idx >= 0 {
		version = version[:idx]
	}
	var release []int
	rest := version
	for {
		end := 0
		for end < len(rest) && rest[end] >= '0' && rest[end] <= '9' {
			end++
		}
		if end == 0 {
			break
		}
		number, _ := strconv.Atoi(rest[:end])
		release = append(release, number)
		rest = rest[end:]
		if !strings.HasPrefix(rest, ".") || len(rest) < 2 || rest[1] < '0' || rest[1] > '9' {
			break
		}
		rest = rest[1:]
	}
	return release, strings.TrimLeft(rest, ".-_")
}

// compareSuffix orders what follows the numeric release: a post-release
// after a plain release, any other suffix (a pre-release) before it, and two
// suffixes of the same kind by their dot separated identifiers.
func compareSuffix(a, b string) int {
	rank := func(suffix string) int {
		switch {
		case suffix == "":
			return 1
		case strings.HasPrefix(strings.ToLower(suffix), "post"):
			return 2
		default:
			return 0
		}
	}
	if ra, rb := rank(a), rank(b); ra != rb {
		if ra < rb {
			return -1
		}
		return 1
	}
	fa, fb := suffixTokens(a), suffixTokens(b)
	for index := 0; index < len(fa) && index < len(fb); index++ {
		x, errX := strconv.Atoi(fa[index])
		y, errY := strconv.Atoi(fb[index])
		switch {
		case errX == nil && errY == nil:
			if x != y {
				if x < y {
					return -1
				}
				return 1
			}
		case errX == nil:
			return -1
		case errY == nil:
			return 1
		default:
			if c := strings.Compare(fa[index], fb[index]); c != 0 {
				return c
			}
		}
	}
	switch {
	case len(fa) < len(fb):
		return -1
	case len(fa) > len(fb):
		return 1
	}
	return 0
}

// suffixTokens splits a suffix into runs of digits and runs of other
// characters, so that "rc10" orders after "rc9".
func suffixTokens(suffix string) []string {
	var tokens []string
	start := -1
	for index := 0; index <= len(suffix); index++ {
		boundary := index == len(suffix) || strings.ContainsRune(".-_", rune(suffix[index]))
		if !boundary && start >= 0 && isDigit(suffix[index]) != isDigit(suffix[start]) {
			boundary = true
		}
		if boundary && start >= 0 {
			tokens = append(tokens, suffix[start:index])
			start = -1
		}
		if index < len(suffix) && !strings.ContainsRune(".-_", rune(suffix[index])) && start < 0 {
			start = index
		}
	}
	return tokens
}

func isDigit(c byte) bool {
	return c >= '0' && c <= '9'
}
