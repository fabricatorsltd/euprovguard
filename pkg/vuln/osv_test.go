package vuln

import (
	"encoding/json"
	"testing"
)

func TestCompareVersionsOrdersReleases(t *testing.T) {
	for _, test := range []struct {
		a, b string
		want int
	}{
		{"2.56.1", "2.20.6", 1},
		{"6.4.2", "6.4.2", 0},
		{"v1.2.3", "1.2.3", 0},
		{"1.0.0-rc.1", "1.0.0", -1},
		{"1.0.0-rc.9", "1.0.0-rc.10", -1},
		{"1.0rc1", "1.0", -1},
		{"1.0.post1", "1.0", 1},
		{"1.2", "1.2.0", 0},
		{"0", "0.0.1", -1},
		{"10.0.0", "9.9.9", 1},
	} {
		if got := CompareVersions(test.a, test.b); got != test.want {
			t.Errorf("CompareVersions(%q, %q) = %d, want %d", test.a, test.b, got, test.want)
		}
	}
}

func TestFixedVersionPicksTheRangeOfTheInstalledVersion(t *testing.T) {
	var record osvVuln
	if err := json.Unmarshal([]byte(`{
		"id": "GHSA-x",
		"affected": [
			{"package": {"ecosystem": "npm", "name": "other"}, "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "0.0.1"}]}]},
			{"package": {"ecosystem": "npm", "name": "vite"}, "ranges": [
				{"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "5.4.15"}, {"introduced": "6.0.0"}, {"fixed": "6.2.7"}]},
				{"type": "GIT", "events": [{"introduced": "0"}, {"fixed": "abc123"}]}
			]}
		]
	}`), &record); err != nil {
		t.Fatal(err)
	}
	for installed, want := range map[string]string{
		"6.2.6": "6.2.7",
		"5.0.0": "5.4.15",
		"6.4.2": "",
	} {
		if got := fixedVersion(record, Dependency{Name: "vite", Version: installed, Ecosystem: "npm"}); got != want {
			t.Errorf("fixedVersion(vite@%s) = %q, want %q", installed, got, want)
		}
	}
}

func TestAVersionlessDependencyIsNeverQueried(t *testing.T) {
	dep := Dependency{Name: "Scriban", Ecosystem: "nuget"}
	if Matchable(dep) {
		t.Fatal("a dependency without a version must not be matchable")
	}
	vulns, err := QueryOSV(dep)
	if err != nil || vulns != nil {
		t.Fatalf("QueryOSV without a version = %v, %v; want no query", vulns, err)
	}
	if !Matchable(Dependency{Name: "Scriban", Version: "7.6.1", Ecosystem: "nuget"}) {
		t.Fatal("an exact NuGet version is matchable")
	}
	if Supported("vcpkg") {
		t.Fatal("vcpkg has no OSV advisories")
	}
}
