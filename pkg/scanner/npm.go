package scanner

import (
	"bufio"
	"encoding/json"
	"fmt"
	"log"
	"os"
	"strings"
)

// packageJSON is the minimal structure of a Node.js package.json file.
type packageJSON struct {
	Name             string            `json:"name"`
	Version          string            `json:"version"`
	Dependencies     map[string]string `json:"dependencies"`
	DevDependencies  map[string]string `json:"devDependencies"`
	PeerDependencies map[string]string `json:"peerDependencies"`
	License          string            `json:"license"`
	// Workspaces is either a list of globs or an object with a packages list.
	Workspaces json.RawMessage `json:"workspaces"`
}

// ParsePackageJSON extracts dependencies from a package.json file.
// It includes dependencies, devDependencies, and peerDependencies sections.
func ParsePackageJSON(path string) ([]Dependency, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("scanner.ParsePackageJSON read %w: %s", err, path)
	}

	var pkg packageJSON
	if err := json.Unmarshal(data, &pkg); err != nil {
		return nil, fmt.Errorf("scanner.ParsePackageJSON parse %w", err)
	}

	var deps []Dependency

	// Runtime dependencies (direct)
	for name, ver := range pkg.Dependencies {
		deps = append(deps, makePkgDep(name, ver, true, false))
	}

	// Dev dependencies - not required for runtime; CRA optional scope
	for name, ver := range pkg.DevDependencies {
		deps = append(deps, makePkgDep(name, ver, true, true))
	}

	// Peer dependencies
	for name, ver := range pkg.PeerDependencies {
		deps = append(deps, makePkgDep(name, ver, false, false))
	}

	log.Printf("[INFO] ParsePackageJSON %s: %d deps", path, len(deps))
	return deps, nil
}

// pkgLockPackage is one entry of the packages map of package-lock.json v2/v3.
type pkgLockPackage struct {
	Version string `json:"version"`
	Dev     bool   `json:"dev"`
	Link    bool   `json:"link"`
}

// pkgLockV1Entry is one entry of the nested dependencies tree of a v1 lock.
type pkgLockV1Entry struct {
	Version      string                    `json:"version"`
	Dev          bool                      `json:"dev"`
	Dependencies map[string]pkgLockV1Entry `json:"dependencies"`
}

// pkgLock is the structure of package-lock.json (supports v1, v2, v3).
type pkgLock struct {
	LockfileVersion int `json:"lockfileVersion"`
	// v2/v3 format: packages map keyed as "node_modules/name"
	Packages map[string]pkgLockPackage `json:"packages"`
	// v1 format: dependencies map keyed by package name
	Dependencies map[string]pkgLockV1Entry `json:"dependencies"`
}

// ParsePackageLockJSON extracts dependencies from package-lock.json.
// It supports lockfile versions 1, 2, and 3. Workspace members and links
// are the project's own packages, not installed ones, and are left out.
func ParsePackageLockJSON(path string) ([]Dependency, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("scanner.ParsePackageLockJSON read %w: %s", err, path)
	}

	var lock pkgLock
	if err := json.Unmarshal(data, &lock); err != nil {
		return nil, fmt.Errorf("scanner.ParsePackageLockJSON parse %w", err)
	}

	var deps []Dependency
	if lock.LockfileVersion >= 2 && len(lock.Packages) > 0 {
		for key, pkg := range lock.Packages {
			// Only installed packages live under node_modules; the root and
			// workspace members are keyed by their directory.
			idx := strings.LastIndex(key, "node_modules/")
			if idx < 0 || pkg.Link || pkg.Version == "" {
				continue
			}
			deps = append(deps, lockedNPMDep(key[idx+len("node_modules/"):], pkg.Version, pkg.Dev))
		}
	} else {
		var walk func(map[string]pkgLockV1Entry)
		walk = func(tree map[string]pkgLockV1Entry) {
			for name, entry := range tree {
				if entry.Version != "" {
					deps = append(deps, lockedNPMDep(name, entry.Version, entry.Dev))
				}
				walk(entry.Dependencies)
			}
		}
		walk(lock.Dependencies)
	}

	log.Printf("[INFO] ParsePackageLockJSON %s: %d deps", path, len(deps))
	return deps, nil
}

// lockedNPMDep builds a dependency a lock file resolved. A version that is
// not a registry release, such as a git URL, is kept as the constraint, and
// one that points inside the project marks the dependency local.
func lockedNPMDep(name, version string, dev bool) Dependency {
	dep := Dependency{Name: name, Ecosystem: "npm", Locked: true, Dev: dev}
	exact, constraint, local := npmRequirement(version)
	dep.Version, dep.Constraint, dep.Local = exact, constraint, local
	dep.PURL = BuildPURL("npm", dep.Name, dep.Version)
	return dep
}

// ParseYarnLock extracts dependencies from a yarn.lock file, in the classic
// v1 format or the YAML format of Yarn 2 and later.
func ParseYarnLock(path string) ([]Dependency, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("scanner.ParseYarnLock open %w: %s", err, path)
	}
	defer f.Close()

	seen := make(map[string]bool)
	var deps []Dependency
	var curName string
	sc := bufio.NewScanner(f)

	for sc.Scan() {
		line := sc.Text()
		trimmed := strings.TrimSpace(line)

		// Skip comments and blank lines
		if strings.HasPrefix(trimmed, "#") || trimmed == "" {
			continue
		}

		// Entry header: `"package@range", "package@range":` or `package@range:`
		if !strings.HasPrefix(line, " ") && !strings.HasPrefix(line, "\t") && strings.HasSuffix(trimmed, ":") {
			entry := strings.TrimSuffix(trimmed, ":")
			spec := strings.Trim(strings.TrimSpace(strings.SplitN(entry, ",", 2)[0]), "\"")
			curName = yarnPackageName(spec)
			// Workspace members and local paths are the project's own code.
			if strings.HasPrefix(curName, "__") || hasLocalProtocol(spec) {
				curName = ""
			}
			continue
		}

		// Version line: `  version "x.y.z"` (v1) or `  version: x.y.z` (v2+)
		fields := strings.Fields(trimmed)
		if len(fields) >= 2 && (fields[0] == "version" || fields[0] == "version:") && curName != "" {
			version := strings.Trim(fields[1], "\"'")
			key := curName + "@" + version
			if !seen[key] {
				seen[key] = true
				deps = append(deps, lockedNPMDep(curName, version, false))
			}
			curName = ""
		}
	}

	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("scanner.ParseYarnLock scan %w", err)
	}

	log.Printf("[INFO] ParseYarnLock %s: %d deps", path, len(deps))
	return deps, nil
}

// yarnPackageName returns the package name of a specifier such as
// "@scope/name@npm:^1.0.0": everything before the first "@" past a scope.
func yarnPackageName(spec string) string {
	if idx := strings.Index(spec[min(1, len(spec)):], "@"); idx >= 0 {
		return spec[:idx+1]
	}
	return spec
}

// hasLocalProtocol reports whether a Yarn specifier points inside the project.
func hasLocalProtocol(spec string) bool {
	for _, protocol := range localProtocols {
		if strings.Contains(spec, "@"+protocol) {
			return true
		}
	}
	return false
}

// makePkgDep constructs a Dependency with populated [PURL] from npm package
// metadata. A range keeps no version: its floor is not what is installed.
func makePkgDep(name, spec string, direct, dev bool) Dependency {
	version, constraint, local := npmRequirement(spec)
	return Dependency{
		Name:       name,
		Version:    version,
		Constraint: constraint,
		Local:      local,
		Ecosystem:  "npm",
		PURL:       BuildPURL("npm", name, version),
		Direct:     direct,
		Dev:        dev,
	}
}
