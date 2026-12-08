//go:build devmodule

package main

// Release is false: this is a development build, for the tests of asclepius. It is the same source
// and the same module as the release form. Its info, and each statement that it signs, says
// "release": false and names no certificate, and the tool refuses it outside its test suite.
const Release = false
