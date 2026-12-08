//go:build devmodule

package main

import "testing"

func TestDevAcceptsTheDevSetting(t *testing.T) {
	if Release {
		t.Fatal("a build with the tag devmodule is not a release build")
	}
	for _, setting := range []string{DevBuild, CertifiedBuild} {
		e := certified("darwin/arm64")
		e.BuildSetting = setting
		if got := e.Refusal(); got != "" {
			t.Errorf("%s: a development build refuses: %q", setting, got)
		}
		info := e.Info()
		if info.Release || info.Certificate != nil || !info.Ready {
			t.Errorf("%s: info = %+v", setting, info)
		}
	}
}
