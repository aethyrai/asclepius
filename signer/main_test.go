package main

import (
	"bytes"
	"encoding/json"
	"os"
	"reflect"
	"sort"
	"strings"
	"testing"
)

func runWith(env Env, args ...string) (code int, stdout, stderr string) {
	var out, errOut bytes.Buffer
	code = run(args, strings.NewReader(""), &out, &errOut, env)
	return code, out.String(), errOut.String()
}

var infoKeys = []string{"algorithm", "certificate", "fips140_enabled", "go_version", "module", "module_build",
	"module_version", "platform", "program", "program_version", "ready", "reason", "release"}

func TestInfoNeverRefuses(t *testing.T) {
	envs := []Env{certified("linux/amd64")}
	for _, c := range notReady() {
		envs = append(envs, c.env)
	}
	for _, env := range envs {
		code, stdout, stderr := runWith(env, "info")
		if code != 0 || stderr != "" {
			t.Errorf("%+v: exit %d, stderr %q", env, code, stderr)
		}
		if !strings.HasSuffix(stdout, "\n") || strings.Count(stdout, "\n") != 1 {
			t.Errorf("%+v: want one line, got %q", env, stdout)
		}
		var doc map[string]any
		if err := json.Unmarshal([]byte(stdout), &doc); err != nil {
			t.Fatalf("%+v: %v", env, err)
		}
		var keys []string
		for k := range doc {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		if !reflect.DeepEqual(keys, infoKeys) {
			t.Errorf("keys = %v", keys)
		}
		if doc["ready"] != (env.Refusal() == "") || doc["reason"] != env.Refusal() {
			t.Errorf("%+v: ready %v, reason %v", env, doc["ready"], doc["reason"])
		}
	}
}

func TestInfoWritesNullForNoCertificate(t *testing.T) {
	e := certified("linux/amd64")
	e.BuildSetting = "latest"
	_, stdout, _ := runWith(e, "info")
	if !strings.Contains(stdout, `"certificate":null`) {
		t.Errorf("stdout = %q", stdout)
	}
}

func TestUnknownCommandIsExit2NoOutput(t *testing.T) {
	for _, args := range [][]string{{}, {"sing"}, {"--help"}, {"info", "extra"}, {""}} {
		code, stdout, stderr := runWith(certified("linux/amd64"), args...)
		if code != 2 || stdout != "" {
			t.Errorf("%v: exit %d, stdout %q", args, code, stdout)
		}
		if !strings.HasPrefix(stderr, "asclepius-signer: ") || strings.Count(stderr, "\n") != 1 {
			t.Errorf("%v: want one line on standard error, got %q", args, stderr)
		}
	}
}

// The Python tool and the dashboards read the list of builds from one JSON file. It must say
// what this program says.
func TestBuildsFileEqualsTheConstants(t *testing.T) {
	raw, err := os.ReadFile("../python/src/asclepius/data/signer-builds.json")
	if err != nil {
		t.Fatal(err)
	}
	var got any
	if err := json.Unmarshal(raw, &got); err != nil {
		t.Fatal(err)
	}
	platforms := []any{}
	for _, p := range Platforms {
		platforms = append(platforms, p)
	}
	want := map[string]any{
		"algorithm":      Algorithm,
		"module":         ModuleName,
		"module_version": ModuleVersion,
		"sign_with":      CertifiedBuild,
		"accepted":       []any{map[string]any{"build": CertifiedBuild, "certificate": Certificate}},
		"development":    []any{map[string]any{"build": DevBuild}},
		"platforms":      platforms,
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("signer-builds.json = %v\nwant %v", got, want)
	}
}

type brokenWriter struct{}

func (brokenWriter) Write([]byte) (int, error) { return 0, os.ErrClosed }

func TestInfoWithAClosedOutputIsExit2(t *testing.T) {
	var errOut bytes.Buffer
	code := run([]string{"info"}, strings.NewReader(""), brokenWriter{}, &errOut, certified("linux/amd64"))
	if code != 2 || !strings.HasPrefix(errOut.String(), "asclepius-signer: ") {
		t.Errorf("exit %d, stderr %q", code, errOut.String())
	}
}
