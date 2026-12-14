package scanner

import (
	"regexp"
	"strings"
)

// npmExact matches one exact semantic version as npm writes it. A shorter
// form such as "1.2" is a range in npm.
var npmExact = regexp.MustCompile(`^v?\d+\.\d+\.\d+(-[0-9A-Za-z.-]+)?(\+[0-9A-Za-z.-]+)?$`)

// nugetExact matches one NuGet version. NuGet reads "1.2" as 1.2.0.
var nugetExact = regexp.MustCompile(`^\d+(\.\d+){0,3}(-[0-9A-Za-z.-]+)?(\+[0-9A-Za-z.-]+)?$`)

// pep440Exact matches one PEP 440 release, as Poetry writes an exact version.
var pep440Exact = regexp.MustCompile(`^v?\d+(\.\d+)*((a|b|rc|\.post|\.dev)\d+)*(\+[0-9A-Za-z.]+)?$`)

// localProtocols point a dependency inside the project instead of a registry.
var localProtocols = []string{"workspace:", "file:", "link:", "portal:"}

// npmRequirement splits an npm specifier into the exact version it names or,
// for anything else, the specifier itself. local reports a protocol that
// points inside the project.
func npmRequirement(spec string) (version, constraint string, local bool) {
	spec = strings.TrimSpace(spec)
	for _, protocol := range localProtocols {
		if strings.HasPrefix(spec, protocol) {
			return "", spec, true
		}
	}
	exact := strings.TrimSpace(strings.TrimPrefix(spec, "="))
	if npmExact.MatchString(exact) {
		return strings.TrimPrefix(exact, "v"), "", false
	}
	return "", spec, false
}

// nugetRequirement splits a NuGet version attribute. A bare version and an
// exact range such as "[1.2.3]" name one version; floating versions and
// ranges do not.
func nugetRequirement(spec string) (version, constraint string) {
	spec = strings.TrimSpace(spec)
	exact := spec
	if strings.HasPrefix(exact, "[") && strings.HasSuffix(exact, "]") && !strings.Contains(exact, ",") {
		exact = strings.TrimSpace(exact[1 : len(exact)-1])
	}
	if nugetExact.MatchString(exact) {
		return exact, ""
	}
	return "", spec
}

// pythonRequirement splits a PEP 508 version specifier. Only a single "=="
// or "===" clause without a wildcard names one version.
func pythonRequirement(spec string) (version, constraint string) {
	spec = strings.TrimSpace(strings.Trim(strings.TrimSpace(spec), "()"))
	exact, ok := strings.CutPrefix(spec, "===")
	if !ok {
		exact, ok = strings.CutPrefix(spec, "==")
	}
	if ok && exact != "" && !strings.ContainsAny(exact, ",*<>!~=; ") {
		return exact, ""
	}
	return "", spec
}

// poetryRequirement splits a Poetry constraint, where a bare version is exact.
func poetryRequirement(spec string) (version, constraint string) {
	spec = strings.TrimSpace(spec)
	if pep440Exact.MatchString(spec) {
		return spec, ""
	}
	return pythonRequirement(spec)
}

// cargoRequirement splits a Cargo requirement. Cargo reads a bare version as
// a caret range, so only "=x.y.z" names one version.
func cargoRequirement(spec string) (version, constraint string) {
	spec = strings.TrimSpace(spec)
	if exact, ok := strings.CutPrefix(spec, "="); ok {
		exact = strings.TrimSpace(exact)
		if npmExact.MatchString(exact) {
			return exact, ""
		}
	}
	return "", spec
}
