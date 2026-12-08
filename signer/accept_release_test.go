//go:build !devmodule

package main

import (
	"strings"
	"testing"
)

func TestReleaseRefusesTheDevSetting(t *testing.T) {
	if !Release {
		t.Fatal("a build without the tag devmodule is a release build")
	}
	e := certified("linux/amd64")
	e.BuildSetting = DevBuild
	got := e.Refusal()
	if !strings.Contains(got, `"v1.26.0"`) || !strings.Contains(got, CertifiedBuild) {
		t.Errorf("refusal = %q", got)
	}
	if info := e.Info(); info.Ready || info.Certificate != nil {
		t.Errorf("info = %+v", info)
	}
}
