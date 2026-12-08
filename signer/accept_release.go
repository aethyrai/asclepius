//go:build !devmodule

package main

// Release is true: this is the form of the program that a release ships.
const Release = true

// acceptedBuilds has the certified archive and nothing else.
var acceptedBuilds = []string{CertifiedBuild}
