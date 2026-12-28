package main

import "runtime/debug"

// version is the release version. The build can set it with -ldflags. It is empty
// in other builds, so read it with buildVersion.
var version string

// buildVersion returns the version of this binary.
func buildVersion() string {
	info, _ := debug.ReadBuildInfo()
	return versionOf(version, info)
}

// versionOf returns set, or else the version that Go wrote in the binary, such as
// the tag that go install used.
func versionOf(set string, info *debug.BuildInfo) string {
	if set != "" {
		return set
	}

	if info == nil || info.Main.Version == "" || info.Main.Version == "(devel)" {
		return "dev"
	}

	return info.Main.Version
}
