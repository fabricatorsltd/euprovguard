package scanner

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io/fs"
	"log"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

// ParsePnpmLock extracts the resolved dependency graph from pnpm-lock.yaml.
// It reads lockfile versions 5 to 9 without a YAML library: the packages
// section names every resolved package, transitive ones included, and the
// importers (or, in a single project lock, the top-level dependency
// sections) say which of them the project declares itself.
func ParsePnpmLock(path string) ([]Dependency, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("scanner.ParsePnpmLock open %w: %s", err, path)
	}
	defer f.Close()

	type pkg struct {
		name, version string
		dev           bool
	}
	var (
		packages []pkg
		section  string
		// block is the dependency section being read and base its indent.
		block   string
		base    int
		depName string
		runtime = make(map[string]bool)
		dev     = make(map[string]bool)
	)
	declare := func(name, version string) {
		version, ok := pnpmVersion(version)
		if !ok {
			return
		}
		key := name + "@" + version
		if block == "devDependencies" {
			dev[key] = true
		} else {
			runtime[key] = true
		}
	}

	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64*1024), 4*1024*1024)
	for sc.Scan() {
		line := sc.Text()
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		indent := len(line) - len(strings.TrimLeft(line, " "))
		key, value, _ := strings.Cut(trimmed, ":")
		key = strings.Trim(key, `'"`)
		value = strings.TrimSpace(value)
		if strings.HasPrefix(trimmed, "'") || strings.HasPrefix(trimmed, `"`) {
			// A quoted key may itself hold a colon, as in "name@link:../x".
			quote := trimmed[:1]
			if end := strings.Index(trimmed[1:], quote); end >= 0 {
				key = trimmed[1 : end+1]
				value = strings.TrimSpace(strings.TrimPrefix(trimmed[end+2:], ":"))
			}
		}

		if indent == 0 {
			section, block = key, ""
			if isPnpmDependencyBlock(key) {
				block, base = key, 2
			}
			continue
		}

		switch section {
		case "packages":
			if indent == 2 {
				if name, version, ok := pnpmPackageKey(key); ok {
					packages = append(packages, pkg{name: name, version: version})
				} else {
					packages = append(packages, pkg{})
				}
			} else if indent == 4 && key == "dev" && value == "true" && len(packages) > 0 {
				packages[len(packages)-1].dev = true
			}
			continue
		case "importers":
			if indent == 4 {
				block = ""
				if isPnpmDependencyBlock(key) {
					block, base = key, 6
				}
				continue
			}
		}

		if block == "" || indent < base {
			continue
		}
		switch {
		case indent == base && value != "":
			// Lockfile v5: "name: version".
			declare(key, value)
		case indent == base:
			depName = key
		case indent == base+2 && key == "version" && depName != "":
			declare(depName, value)
		}
	}
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("scanner.ParsePnpmLock scan %w", err)
	}

	seen := make(map[string]bool)
	var deps []Dependency
	for _, entry := range packages {
		key := entry.name + "@" + entry.version
		if entry.name == "" || seen[key] {
			continue
		}
		seen[key] = true
		dep := lockedNPMDep(entry.name, entry.version, entry.dev || (dev[key] && !runtime[key]))
		dep.Direct = runtime[key] || dev[key]
		deps = append(deps, dep)
	}

	log.Printf("[INFO] ParsePnpmLock %s: %d deps", path, len(deps))
	return deps, nil
}

func isPnpmDependencyBlock(key string) bool {
	return key == "dependencies" || key == "devDependencies" || key == "optionalDependencies"
}

// pnpmPackageKey splits a packages key: "/name/1.2.3_peer" (v5),
// "/name@1.2.3(peer)" (v6) or "name@1.2.3" (v9).
func pnpmPackageKey(key string) (name, version string, ok bool) {
	key = strings.TrimPrefix(key, "/")
	if idx := strings.Index(key, "("); idx >= 0 {
		key = key[:idx]
	}
	if at := strings.Index(key[min(1, len(key)):], "@"); at >= 0 {
		name, version = key[:at+1], key[at+2:]
	}
	if !validNPMName(name) {
		// v5: the version is the first path segment after the name that
		// starts with a digit; a peer suffix may follow it.
		name, version = "", ""
		segments := strings.Split(key, "/")
		for index := 1; index < len(segments); index++ {
			if segment := segments[index]; segment != "" && segment[0] >= '0' && segment[0] <= '9' {
				name, version = strings.Join(segments[:index], "/"), segment
				break
			}
		}
	}
	version, ok = pnpmVersion(version)
	return name, version, ok && validNPMName(name)
}

// validNPMName reports whether name has the shape of a package name: one
// segment, or a scope and one segment.
func validNPMName(name string) bool {
	if name == "" {
		return false
	}
	if strings.HasPrefix(name, "@") {
		return strings.Count(name, "/") == 1
	}
	return !strings.Contains(name, "/")
}

// pnpmVersion strips the peer suffix of a resolved version and rejects what
// is not a registry release, such as "link:../pkg" or a tarball URL.
func pnpmVersion(version string) (string, bool) {
	version = strings.Trim(version, `'"`)
	if idx := strings.Index(version, "("); idx >= 0 {
		version = version[:idx]
	}
	if idx := strings.Index(version, "_"); idx >= 0 {
		version = version[:idx]
	}
	return version, version != "" && version[0] >= '0' && version[0] <= '9'
}

// Workspace is a package of an npm, Yarn or pnpm workspace.
type Workspace struct {
	// Name and Version are read from the member's package.json.
	Name    string
	Version string
	// Dir is the member directory.
	Dir string
}

// FindNPMWorkspaces lists the workspace members that the "workspaces" field
// of root/package.json or root/pnpm-workspace.yaml declares.
func FindNPMWorkspaces(root string) ([]Workspace, error) {
	patterns, err := workspacePatterns(root)
	if err != nil || len(patterns) == 0 {
		return nil, err
	}
	var include, exclude []*regexp.Regexp
	for _, pattern := range patterns {
		if negated, ok := strings.CutPrefix(pattern, "!"); ok {
			exclude = append(exclude, globRegexp(negated))
		} else {
			include = append(include, globRegexp(pattern))
		}
	}

	var members []Workspace
	err = filepath.WalkDir(root, func(path string, entry fs.DirEntry, err error) error {
		if err != nil || !entry.IsDir() {
			return nil
		}
		name := entry.Name()
		if path != root && (name == "node_modules" || strings.HasPrefix(name, ".")) {
			return filepath.SkipDir
		}
		rel, err := filepath.Rel(root, path)
		if err != nil || rel == "." {
			return nil
		}
		rel = filepath.ToSlash(rel)
		if !matchesAny(include, rel) || matchesAny(exclude, rel) {
			return nil
		}
		data, err := os.ReadFile(filepath.Join(path, "package.json"))
		if err != nil {
			return nil
		}
		var manifest packageJSON
		if json.Unmarshal(data, &manifest) == nil && manifest.Name != "" {
			members = append(members, Workspace{Name: manifest.Name, Version: manifest.Version, Dir: path})
		}
		return nil
	})
	return members, err
}

// workspacePatterns reads the member globs of a workspace root.
func workspacePatterns(root string) ([]string, error) {
	var patterns []string
	if data, err := os.ReadFile(filepath.Join(root, "package.json")); err == nil {
		var manifest packageJSON
		if err := json.Unmarshal(data, &manifest); err != nil {
			return nil, fmt.Errorf("scanner.FindNPMWorkspaces parse %w", err)
		}
		var list []string
		var object struct {
			Packages []string `json:"packages"`
		}
		if json.Unmarshal(manifest.Workspaces, &list) == nil {
			patterns = append(patterns, list...)
		} else if json.Unmarshal(manifest.Workspaces, &object) == nil {
			patterns = append(patterns, object.Packages...)
		}
	}

	f, err := os.Open(filepath.Join(root, "pnpm-workspace.yaml"))
	if os.IsNotExist(err) {
		return patterns, nil
	}
	if err != nil {
		return nil, fmt.Errorf("scanner.FindNPMWorkspaces open %w", err)
	}
	defer f.Close()
	inPackages := false
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := sc.Text()
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		if !strings.HasPrefix(line, " ") && !strings.HasPrefix(line, "-") {
			inPackages = strings.HasPrefix(trimmed, "packages:")
			continue
		}
		if item, ok := strings.CutPrefix(trimmed, "-"); ok && inPackages {
			patterns = append(patterns, strings.Trim(strings.TrimSpace(item), `'"`))
		}
	}
	return patterns, sc.Err()
}

// globRegexp turns a workspace glob into a regular expression on slash
// separated relative paths: "*" stays within a directory, "**" crosses them.
func globRegexp(pattern string) *regexp.Regexp {
	pattern = strings.TrimSuffix(strings.TrimPrefix(pattern, "./"), "/")
	var out strings.Builder
	out.WriteString("^")
	for index := 0; index < len(pattern); index++ {
		switch c := pattern[index]; c {
		case '*':
			if index+1 < len(pattern) && pattern[index+1] == '*' {
				index++
				if index+1 < len(pattern) && pattern[index+1] == '/' {
					index++
					out.WriteString("(.*/)?")
				} else {
					out.WriteString(".*")
				}
			} else {
				out.WriteString("[^/]*")
			}
		case '?':
			out.WriteString("[^/]")
		default:
			out.WriteString(regexp.QuoteMeta(string(c)))
		}
	}
	out.WriteString("$")
	return regexp.MustCompile(out.String())
}

func matchesAny(patterns []*regexp.Regexp, path string) bool {
	for _, pattern := range patterns {
		if pattern.MatchString(path) {
			return true
		}
	}
	return false
}
