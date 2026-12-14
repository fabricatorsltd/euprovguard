package scanner

import (
	"encoding/json"
	"encoding/xml"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

// packageReference is a PackageReference item. MSBuild accepts its metadata
// as an attribute or as a child element.
type packageReference struct {
	Include                string `xml:"Include,attr"`
	Update                 string `xml:"Update,attr"`
	Version                string `xml:"Version,attr"`
	VersionOverride        string `xml:"VersionOverride,attr"`
	VersionElement         string `xml:"Version"`
	VersionOverrideElement string `xml:"VersionOverride"`
}

// requested returns the version the reference itself asks for, if any.
func (ref packageReference) requested() string {
	for _, value := range []string{ref.VersionOverride, ref.VersionOverrideElement, ref.Version, ref.VersionElement} {
		if value = strings.TrimSpace(value); value != "" {
			return value
		}
	}
	return ""
}

// csprojXML is the minimal XML structure of a .csproj file.
// PackageReference elements may appear inside any ItemGroup.
type csprojXML struct {
	ItemGroups []struct {
		PackageRefs []packageReference `xml:"PackageReference"`
	} `xml:"ItemGroup"`
}

// ParseCSProj extracts direct NuGet dependencies from an MSBuild project file.
// It reads <PackageReference Include="Name" Version="X.Y.Z" /> elements. With
// Central Package Management a reference carries no version: it comes from
// the nearest Directory.Packages.props above the project, as MSBuild finds it,
// and GlobalPackageReference items there apply to the project too. Returns
// dependencies with Name, Version, [PURL], Ecosystem="nuget", and Direct=true;
// a reference no version resolves keeps an empty Version.
func ParseCSProj(path string) ([]Dependency, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("scanner.ParseCSProj read %w: %s", err, path)
	}

	var proj csprojXML
	if err := xml.Unmarshal(data, &proj); err != nil {
		return nil, fmt.Errorf("scanner.ParseCSProj parse %w", err)
	}
	central, err := centralPackages(filepath.Dir(path))
	if err != nil {
		return nil, fmt.Errorf("scanner.ParseCSProj %w", err)
	}

	var deps []Dependency
	add := func(name, spec string) {
		version, constraint := nugetRequirement(spec)
		dep := Dependency{
			Name:       name,
			Version:    version,
			Constraint: constraint,
			Ecosystem:  "nuget",
			Direct:     true,
		}
		dep.PURL = BuildPURL("nuget", dep.Name, dep.Version)
		deps = append(deps, dep)
	}
	for _, ig := range proj.ItemGroups {
		for _, ref := range ig.PackageRefs {
			if ref.Include == "" {
				continue
			}
			spec := ref.requested()
			if spec == "" {
				spec = central.versions[strings.ToLower(ref.Include)]
			}
			add(ref.Include, spec)
		}
	}
	for _, ref := range central.global {
		add(ref.Include, ref.requested())
	}

	log.Printf("[INFO] ParseCSProj %s: %d deps", path, len(deps))
	return deps, nil
}

// directoryPackagesProps is the XML structure of Directory.Packages.props.
type directoryPackagesProps struct {
	Imports []struct {
		Project string `xml:"Project,attr"`
	} `xml:"Import"`
	ItemGroups []struct {
		Versions []packageReference `xml:"PackageVersion"`
		Global   []packageReference `xml:"GlobalPackageReference"`
	} `xml:"ItemGroup"`
}

// centralPackageTable is what Central Package Management defines for a project.
type centralPackageTable struct {
	// versions maps a lower-case package id to its central version.
	versions map[string]string
	global   []packageReference
}

// centralPackages reads the nearest Directory.Packages.props at or above dir.
// A props file that imports the next one above it inherits its versions and
// overrides them, which is how nested central management is written.
func centralPackages(dir string) (centralPackageTable, error) {
	table := centralPackageTable{versions: make(map[string]string)}
	path := fileAbove(dir, "Directory.Packages.props")
	var chain []directoryPackagesProps
	for path != "" {
		data, err := os.ReadFile(path)
		if err != nil {
			return table, fmt.Errorf("read %w", err)
		}
		var props directoryPackagesProps
		if err := xml.Unmarshal(data, &props); err != nil {
			return table, fmt.Errorf("parse %s: %w", path, err)
		}
		chain = append(chain, props)
		next := ""
		for _, imported := range props.Imports {
			if strings.Contains(imported.Project, "Directory.Packages.props") {
				next = fileAbove(filepath.Dir(filepath.Dir(path)), "Directory.Packages.props")
			}
		}
		path = next
	}
	// Apply the outermost file first, so the nearest one wins.
	for index := len(chain) - 1; index >= 0; index-- {
		for _, group := range chain[index].ItemGroups {
			for _, entry := range group.Versions {
				// A nested file overrides an inherited version with Update.
				name := entry.Include
				if name == "" {
					name = entry.Update
				}
				if name != "" {
					table.versions[strings.ToLower(name)] = entry.requested()
				}
			}
			for _, entry := range group.Global {
				if entry.Include != "" {
					table.global = append(table.global, entry)
				}
			}
		}
	}
	return table, nil
}

// fileAbove returns the first file called name in dir or one of its parents,
// or "" when there is none.
func fileAbove(dir, name string) string {
	for {
		candidate := filepath.Join(dir, name)
		if info, err := os.Stat(candidate); err == nil && !info.IsDir() {
			return candidate
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			return ""
		}
		dir = parent
	}
}

// solutionProject matches a project line of a .sln file.
var solutionProject = regexp.MustCompile(`^Project\("\{[^}]+\}"\)\s*=\s*"[^"]*",\s*"([^"]+)"`)

// slnxProject matches a project element of a .slnx file.
var slnxProject = regexp.MustCompile(`<Project\s[^>]*Path="([^"]+)"`)

// FindDotNetProjects lists the MSBuild project files of root: those in root
// itself and those the solution files in root reference, wherever they live.
func FindDotNetProjects(root string) ([]string, error) {
	seen := make(map[string]bool)
	var projects []string
	add := func(path string) {
		switch strings.ToLower(filepath.Ext(path)) {
		case ".csproj", ".fsproj", ".vbproj":
		default:
			return
		}
		path = filepath.Clean(path)
		if info, err := os.Stat(path); err != nil || info.IsDir() || seen[path] {
			return
		}
		seen[path] = true
		projects = append(projects, path)
	}

	for _, pattern := range []string{"*.csproj", "*.fsproj", "*.vbproj"} {
		matches, _ := filepath.Glob(filepath.Join(root, pattern))
		for _, match := range matches {
			add(match)
		}
	}
	for _, pattern := range []string{"*.sln", "*.slnx"} {
		solutions, _ := filepath.Glob(filepath.Join(root, pattern))
		for _, solution := range solutions {
			data, err := os.ReadFile(solution)
			if err != nil {
				return nil, fmt.Errorf("scanner.FindDotNetProjects read %w", err)
			}
			pattern := solutionProject
			if strings.HasSuffix(solution, ".slnx") {
				pattern = slnxProject
			}
			for _, line := range strings.Split(string(data), "\n") {
				if match := pattern.FindStringSubmatch(strings.TrimSpace(line)); match != nil {
					relative := strings.ReplaceAll(match[1], "\\", "/")
					add(filepath.Join(filepath.Dir(solution), filepath.FromSlash(relative)))
				}
			}
		}
	}
	return projects, nil
}

// packagesConfigXML is the XML structure of a packages.config file (legacy NuGet format).
type packagesConfigXML struct {
	Packages []struct {
		ID      string `xml:"id,attr"`
		Version string `xml:"version,attr"`
	} `xml:"package"`
}

// ParsePackagesConfig extracts NuGet dependencies from a packages.config file.
// packages.config is the legacy NuGet format used in .NET Framework projects.
// Returns dependencies with Name, Version, [PURL], Ecosystem="nuget", and Direct=true.
func ParsePackagesConfig(path string) ([]Dependency, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("scanner.ParsePackagesConfig read %w: %s", err, path)
	}

	var config packagesConfigXML
	if err := xml.Unmarshal(data, &config); err != nil {
		return nil, fmt.Errorf("scanner.ParsePackagesConfig parse %w", err)
	}

	var deps []Dependency
	for _, pkg := range config.Packages {
		if pkg.ID == "" {
			continue
		}
		dep := Dependency{
			Name:      pkg.ID,
			Version:   pkg.Version,
			Ecosystem: "nuget",
			Direct:    true,
		}
		dep.PURL = BuildPURL("nuget", dep.Name, dep.Version)
		deps = append(deps, dep)
	}

	log.Printf("[INFO] ParsePackagesConfig %s: %d deps", path, len(deps))
	return deps, nil
}

// nugetLockEntry represents a single package entry in packages.lock.json.
type nugetLockEntry struct {
	Type        string `json:"type"`
	Resolved    string `json:"resolved"`
	ContentHash string `json:"contentHash"`
}

// ParseNuGetLock extracts the complete dependency graph from a packages.lock.json file.
// The file is generated by NuGet and contains all direct and transitive dependencies,
// each labeled with "type": "Direct" or "Transitive". Returns dependencies with Name,
// Version, [PURL], Ecosystem="nuget", and Direct set per type.
func ParseNuGetLock(path string) ([]Dependency, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("scanner.ParseNuGetLock read %w: %s", err, path)
	}

	// Structure: {"version":1, "dependencies":{"net8.0":{"PkgName":{...}}}}
	var raw struct {
		Version      int                                  `json:"version"`
		Dependencies map[string]map[string]nugetLockEntry `json:"dependencies"`
	}
	if err := json.Unmarshal(data, &raw); err != nil {
		return nil, fmt.Errorf("scanner.ParseNuGetLock parse %w", err)
	}

	seen := make(map[string]bool)
	var deps []Dependency

	for _, pkgs := range raw.Dependencies {
		for name, entry := range pkgs {
			if entry.Resolved == "" {
				continue
			}
			key := strings.ToLower(name) + "@" + entry.Resolved
			if seen[key] {
				continue
			}
			seen[key] = true

			dep := Dependency{
				Name:      name,
				Version:   entry.Resolved,
				Ecosystem: "nuget",
				Locked:    true,
				Direct:    strings.EqualFold(entry.Type, "Direct"),
			}
			dep.PURL = BuildPURL("nuget", dep.Name, dep.Version)
			deps = append(deps, dep)
		}
	}

	log.Printf("[INFO] ParseNuGetLock %s: %d deps", path, len(deps))
	return deps, nil
}
