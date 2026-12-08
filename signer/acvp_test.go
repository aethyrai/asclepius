package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type acvpFile struct {
	ParameterSet       string `json:"parameterSet"`
	SignatureInterface string `json:"signatureInterface"`
	PreHash            string `json:"preHash"`
	Tests              []struct {
		TcID       int    `json:"tcId"`
		TestPassed bool   `json:"testPassed"`
		PK         string `json:"pk"`
		Message    string `json:"message"`
		Context    string `json:"context"`
		Signature  string `json:"signature"`
		Reason     string `json:"reason"`
	} `json:"tests"`
}

// The NIST ACVP signature verification vectors for ML-DSA-65, external interface, no pre-hash.
// testdata/README.md gives the source and the digests.
func TestACVPSigVer65(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("testdata", "acvp-ml-dsa-65-sigver.json"))
	if err != nil {
		t.Fatal(err)
	}
	var file acvpFile
	if err := json.Unmarshal(raw, &file); err != nil {
		t.Fatal(err)
	}
	if file.ParameterSet != "ML-DSA-65" || file.SignatureInterface != "external" || file.PreHash != "pure" {
		t.Fatalf("not the vectors of this program: %+v", file)
	}
	if len(file.Tests) != 15 {
		t.Fatalf("%d vectors, want 15", len(file.Tests))
	}
	unhex := func(s string) []byte {
		b, err := hex.DecodeString(s)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	valid, invalid := 0, 0
	for _, v := range file.Tests {
		got, err := verifyMessage(unhex(v.PK), unhex(v.Message), unhex(v.Signature), string(unhex(v.Context)))
		if err != nil {
			t.Errorf("tcId %d: %v", v.TcID, err)
		}
		if got != v.TestPassed {
			t.Errorf("tcId %d (%s): verify = %v, want %v", v.TcID, v.Reason, got, v.TestPassed)
		}
		if v.TestPassed {
			valid++
		} else {
			invalid++
		}
	}
	if valid == 0 || invalid == 0 {
		t.Errorf("%d valid and %d not valid vectors: the file must have both", valid, invalid)
	}
}

// The README of testdata states the digest of the vector file. A changed file fails here.
func TestTheVectorFileHasItsRecordedDigest(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("testdata", "acvp-ml-dsa-65-sigver.json"))
	if err != nil {
		t.Fatal(err)
	}
	readme, err := os.ReadFile(filepath.Join("testdata", "README.md"))
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(raw)
	if !strings.Contains(string(readme), "`"+hex.EncodeToString(sum[:])+"`") {
		t.Errorf("testdata/README.md does not have the digest %x of the vector file", sum)
	}
}
