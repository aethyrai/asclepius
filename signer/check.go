package main

import (
	"crypto/fips140"
	"fmt"
	"runtime"
	"runtime/debug"
	"slices"
)

// Env is what the program measured about itself. The tests give their own values.
type Env struct {
	HaveBuildInfo bool
	BuildSetting  string // the build setting GOFIPS140
	GoVersion     string
	Platform      string // GOOS/GOARCH
	FIPSEnabled   bool   // crypto/fips140.Enabled()
}

func readEnv() Env {
	e := Env{
		GoVersion:   runtime.Version(),
		Platform:    runtime.GOOS + "/" + runtime.GOARCH,
		FIPSEnabled: fips140.Enabled(),
	}
	if info, ok := debug.ReadBuildInfo(); ok {
		e.HaveBuildInfo = true
		for _, s := range info.Settings {
			if s.Key == "GOFIPS140" {
				e.BuildSetting = s.Value
			}
		}
	}
	return e
}

// Refusal gives the reason that the program does no key operation, or "" when it is ready.
// The order of the checks is fixed: build information, the module build, the mode, the platform.
func (e Env) Refusal() string {
	switch {
	case !e.HaveBuildInfo:
		return "no build information: the program cannot show which module it has"
	case !slices.Contains(acceptedBuilds, e.BuildSetting):
		return fmt.Sprintf("the module build %q is not accepted: this program works only as a build of %s",
			e.BuildSetting, CertifiedBuild)
	case !e.FIPSEnabled:
		return "FIPS 140-3 mode is off"
	case !slices.Contains(Platforms, e.Platform):
		return fmt.Sprintf("the platform %q is not supported", e.Platform)
	}
	return ""
}

// Info is the answer of the command info. Each key operation also gives it.
type Info struct {
	Program        string  `json:"program"`
	ProgramVersion string  `json:"program_version"`
	Algorithm      string  `json:"algorithm"`
	Module         string  `json:"module"`
	ModuleVersion  string  `json:"module_version"`
	ModuleBuild    string  `json:"module_build"`
	Certificate    *string `json:"certificate"`
	FIPS140Enabled bool    `json:"fips140_enabled"`
	Release        bool    `json:"release"`
	GoVersion      string  `json:"go_version"`
	Platform       string  `json:"platform"`
	Ready          bool    `json:"ready"`
	Reason         string  `json:"reason"`
}

// Info reports. It never refuses.
func (e Env) Info() Info {
	reason := e.Refusal()
	info := Info{
		Program:        Program,
		ProgramVersion: ProgramVersion,
		Algorithm:      Algorithm,
		Module:         ModuleName,
		ModuleVersion:  ModuleVersion,
		ModuleBuild:    e.BuildSetting,
		FIPS140Enabled: e.FIPSEnabled,
		Release:        Release,
		GoVersion:      e.GoVersion,
		Platform:       e.Platform,
		Ready:          reason == "",
		Reason:         reason,
	}
	// Only a release build of the certified archive names the certificate.
	if Release && e.BuildSetting == CertifiedBuild {
		certificate := Certificate
		info.Certificate = &certificate
	}
	return info
}
