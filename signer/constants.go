package main

// The constants of the signing module. This file is the one source of these values.
// The record docs/standards/cmvp-5581-go-cryptographic-module.md gives the primary documents
// behind each value. The test TestBuildsFileEqualsTheConstants holds the list that the Python
// tool reads (python/src/asclepius/data/signer-builds.json) equal to this file.
const (
	Program        = "asclepius-signer"
	ProgramVersion = "0.2.0"

	Algorithm     = "ML-DSA-65"
	ModuleName    = "Go Cryptographic Module"
	ModuleVersion = "v1.26.0"

	// CertifiedBuild is the value of the build setting GOFIPS140 in a program that was built
	// from the certified source archive, lib/fips140/v1.26.0-cd900eea.zip.
	CertifiedBuild = "v1.26.0-cd900eea"
	// Certificate is the FIPS 140-3 certificate of CertifiedBuild.
	Certificate = "CMVP #5581"

	// MaxMessage is the largest message that the program signs or verifies, in bytes.
	MaxMessage = 64 << 20
)

// acceptedBuilds are the values of the build setting GOFIPS140 that this program works with: the
// certified archive and nothing else, in the release form and in the development form.
var acceptedBuilds = []string{CertifiedBuild}

// Platforms are the builds of the module that this project builds, tests and ships. The
// certificate lists more builds (Windows, FreeBSD and other Linux architectures): the project does
// not test them. It lists no build for darwin/amd64.
var Platforms = []string{"linux/amd64", "linux/arm64", "darwin/arm64"}
