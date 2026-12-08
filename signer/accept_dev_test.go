//go:build devmodule

package main

import "testing"

func TestADevelopmentBuildIsReadyAndNamesNoCertificate(t *testing.T) {
	if Release {
		t.Fatal("a build with the tag devmodule is not a release build")
	}
	e := certified("darwin/arm64")
	if got := e.Refusal(); got != "" {
		t.Errorf("a development build of the certified archive refuses: %q", got)
	}
	info := e.Info()
	if info.Release || info.Certificate != nil || !info.Ready {
		t.Errorf("info = %+v", info)
	}
}
