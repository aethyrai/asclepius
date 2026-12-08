//go:build devmodule

package main

// Release is false: this is a development build. It differs from a release build in one
// rule: it also accepts the module version from an archive that is not the certified one.
// Its info, and each statement that it signs, says "release": false and names no certificate.
const Release = false

var acceptedBuilds = []string{CertifiedBuild, DevBuild}
