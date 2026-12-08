package main

import (
	"runtime"
	"strings"
	"testing"
)

// certified is the environment of a release program on a tested platform.
func certified(platform string) Env {
	return Env{HaveBuildInfo: true, BuildSetting: CertifiedBuild, GoVersion: "go1.27.5",
		Platform: platform, FIPSEnabled: true}
}

type refusalCase struct {
	name string
	env  Env
	want []string // each text must be in the refusal
}

// notReady lists environments that each build refuses, in the order of the checks.
func notReady() []refusalCase {
	cases := []refusalCase{
		{"no build information", Env{Platform: "linux/amd64", FIPSEnabled: true}, []string{"no build information"}},
		{"FIPS 140-3 mode off", Env{HaveBuildInfo: true, BuildSetting: CertifiedBuild, Platform: "linux/amd64"},
			[]string{"FIPS 140-3 mode is off"}},
	}
	for _, setting := range []string{"latest", "", "v1.0.0-c2097c7c", "v1.26.0-00000000", "off"} {
		e := certified("linux/amd64")
		e.BuildSetting = setting
		cases = append(cases, refusalCase{"setting " + setting, e, []string{`"` + setting + `"`, CertifiedBuild}})
	}
	for _, platform := range []string{"darwin/amd64", "windows/amd64", "linux/386", ""} {
		cases = append(cases, refusalCase{"platform " + platform, certified(platform), []string{`"` + platform + `"`}})
	}
	return cases
}

func TestRefusalOrder(t *testing.T) {
	for _, c := range notReady() {
		got := c.env.Refusal()
		if got == "" {
			t.Errorf("%s: no refusal", c.name)
		}
		for _, text := range c.want {
			if !strings.Contains(got, text) {
				t.Errorf("%s: the refusal %q does not have %q", c.name, got, text)
			}
		}
		if strings.Contains(got, "\n") {
			t.Errorf("%s: the refusal has more than one line: %q", c.name, got)
		}
	}
	for _, platform := range Platforms {
		if got := certified(platform).Refusal(); got != "" {
			t.Errorf("%s: a certified build refuses: %q", platform, got)
		}
	}
}

// Each check comes before the next one: an environment that fails all four names the first.
func TestRefusalNamesTheFirstFailedCheck(t *testing.T) {
	bad := Env{HaveBuildInfo: true, BuildSetting: "latest", Platform: "windows/amd64"}
	if got := bad.Refusal(); !strings.Contains(got, `"latest"`) {
		t.Errorf("want the build setting first, got %q", got)
	}
	bad.BuildSetting = CertifiedBuild
	if got := bad.Refusal(); !strings.Contains(got, "FIPS 140-3 mode is off") {
		t.Errorf("want the mode before the platform, got %q", got)
	}
	bad.HaveBuildInfo = false
	if got := bad.Refusal(); !strings.Contains(got, "no build information") {
		t.Errorf("want the build information first, got %q", got)
	}
}

func TestPlatformsAreTheThreeOfTheCertificate(t *testing.T) {
	want := []string{"linux/amd64", "linux/arm64", "darwin/arm64"}
	if strings.Join(Platforms, " ") != strings.Join(want, " ") {
		t.Errorf("Platforms = %v", Platforms)
	}
}

func TestInfoOfACertifiedBuild(t *testing.T) {
	info := certified("linux/arm64").Info()
	if info.Program != "asclepius-signer" || info.ProgramVersion != "0.2.0" || info.Algorithm != "ML-DSA-65" {
		t.Errorf("identity: %+v", info)
	}
	if info.Module != "Go Cryptographic Module" || info.ModuleVersion != "v1.26.0" ||
		info.ModuleBuild != "v1.26.0-cd900eea" {
		t.Errorf("module: %+v", info)
	}
	if !info.Ready || info.Reason != "" || !info.FIPS140Enabled {
		t.Errorf("state: %+v", info)
	}
	if info.GoVersion != "go1.27.5" || info.Platform != "linux/arm64" {
		t.Errorf("measured values: %+v", info)
	}
	if info.Release != Release {
		t.Errorf("release = %v, the build says %v", info.Release, Release)
	}
	// Only a release build of the certified archive names the certificate.
	if Release && (info.Certificate == nil || *info.Certificate != "CMVP #5581") {
		t.Errorf("certificate = %v", info.Certificate)
	}
	if !Release && info.Certificate != nil {
		t.Errorf("a development build names a certificate: %q", *info.Certificate)
	}
}

func TestInfoOfAnotherBuild(t *testing.T) {
	for _, c := range notReady() {
		info := c.env.Info()
		if info.Ready || info.Reason == "" || info.Reason != c.env.Refusal() {
			t.Errorf("%s: ready %v, reason %q", c.name, info.Ready, info.Reason)
		}
		if info.ModuleBuild != c.env.BuildSetting {
			t.Errorf("%s: module_build %q is not the measured setting", c.name, info.ModuleBuild)
		}
		if c.env.BuildSetting != CertifiedBuild && info.Certificate != nil {
			t.Errorf("%s: a certificate for the setting %q", c.name, c.env.BuildSetting)
		}
	}
}

func TestReadEnvMeasuresThisProcess(t *testing.T) {
	e := readEnv()
	if e.Platform != runtime.GOOS+"/"+runtime.GOARCH || e.GoVersion != runtime.Version() {
		t.Errorf("readEnv() = %+v", e)
	}
	// A test binary has build information. Its module is not the certified archive unless the
	// run sets GOFIPS140, so no assertion on the setting.
	if !e.HaveBuildInfo {
		t.Errorf("no build information in a test binary")
	}
}
