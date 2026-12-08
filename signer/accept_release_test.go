//go:build !devmodule

package main

import "testing"

func TestAReleaseBuildNamesTheCertificate(t *testing.T) {
	if !Release {
		t.Fatal("a build without the tag devmodule is a release build")
	}
	info := certified("linux/amd64").Info()
	if !info.Release || !info.Ready || info.Certificate == nil || *info.Certificate != Certificate {
		t.Errorf("info = %+v", info)
	}
}
