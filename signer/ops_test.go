package main

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

var ready = certified("linux/amd64")

func runIn(env Env, stdin io.Reader, args ...string) (code int, stdout, stderr string) {
	var out, errOut bytes.Buffer
	code = run(args, stdin, &out, &errOut, env)
	return code, out.String(), errOut.String()
}

// refused holds the contract of exit 2: no byte of output and one line with the reason.
func refused(t *testing.T, what string, code int, stdout, stderr string) {
	t.Helper()
	if code != 2 || stdout != "" {
		t.Errorf("%s: exit %d, stdout %q", what, code, stdout)
	}
	if !strings.HasPrefix(stderr, "asclepius-signer: ") || strings.Count(stderr, "\n") != 1 {
		t.Errorf("%s: want one line on standard error, got %q", what, stderr)
	}
}

func newKey(t *testing.T) (secret, public string) {
	t.Helper()
	dir := t.TempDir()
	secret, public = filepath.Join(dir, "k.sec"), filepath.Join(dir, "k.pub")
	if code, _, stderr := runIn(ready, strings.NewReader(""), "keygen", "--secret-out", secret, "--public-out", public); code != 0 {
		t.Fatalf("keygen: exit %d: %s", code, stderr)
	}
	return secret, public
}

func signOf(t *testing.T, secret string, message []byte) []byte {
	t.Helper()
	code, stdout, stderr := runIn(ready, bytes.NewReader(message), "sign", "--secret", secret, "--expect-build", CertifiedBuild)
	if code != 0 {
		t.Fatalf("sign: exit %d: %s", code, stderr)
	}
	var answer struct {
		Signature string `json:"signature"`
	}
	if err := json.Unmarshal([]byte(stdout), &answer); err != nil {
		t.Fatal(err)
	}
	signature, err := base64.StdEncoding.DecodeString(answer.Signature)
	if err != nil {
		t.Fatal(err)
	}
	return signature
}

func write(t *testing.T, name string, data []byte) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func names(t *testing.T, dir string) []string {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, e := range entries {
		out = append(out, e.Name())
	}
	return out
}

func TestKeygenWritesBothFilesWithModes(t *testing.T) {
	dir := t.TempDir()
	secret, public := filepath.Join(dir, "k.sec"), filepath.Join(dir, "k.pub")
	code, stdout, stderr := runIn(ready, strings.NewReader(""), "keygen", "--secret-out", secret, "--public-out", public)
	if code != 0 || stderr != "" {
		t.Fatalf("exit %d: %s", code, stderr)
	}
	for _, want := range []struct {
		path string
		size int64
		mode os.FileMode
	}{{secret, 32, 0o600}, {public, 1952, 0o644}} {
		st, err := os.Stat(want.path)
		if err != nil {
			t.Fatal(err)
		}
		if st.Size() != want.size || st.Mode().Perm() != want.mode {
			t.Errorf("%s: %d bytes, mode %o", want.path, st.Size(), st.Mode().Perm())
		}
	}
	if got := names(t, dir); len(got) != 2 {
		t.Errorf("the directory has %v: want the two key files only", got)
	}
	var info Info
	if err := json.Unmarshal([]byte(stdout), &info); err != nil || !info.Ready || info.ModuleBuild != CertifiedBuild {
		t.Errorf("the answer is not the info object: %q (%v)", stdout, err)
	}
	seed, _ := os.ReadFile(secret)
	if strings.Contains(stdout, base64.StdEncoding.EncodeToString(seed)) || bytes.Contains([]byte(stdout), seed) {
		t.Error("the secret key is on standard output")
	}
}

func TestKeygenGivesANewKeyEachTime(t *testing.T) {
	a, _ := newKey(t)
	b, _ := newKey(t)
	seedA, _ := os.ReadFile(a)
	seedB, _ := os.ReadFile(b)
	if bytes.Equal(seedA, seedB) || bytes.Equal(seedA, make([]byte, 32)) {
		t.Error("two runs of keygen gave the same key, or a key of zeros")
	}
}

func TestKeygenRefusesAnExistingFile(t *testing.T) {
	for _, existing := range []string{"k.sec", "k.pub"} {
		dir := t.TempDir()
		old := filepath.Join(dir, existing)
		if err := os.WriteFile(old, []byte("the old file"), 0o600); err != nil {
			t.Fatal(err)
		}
		code, stdout, stderr := runIn(ready, strings.NewReader(""), "keygen",
			"--secret-out", filepath.Join(dir, "k.sec"), "--public-out", filepath.Join(dir, "k.pub"))
		refused(t, existing, code, stdout, stderr)
		if got, _ := os.ReadFile(old); string(got) != "the old file" {
			t.Errorf("%s: the old file changed: %q", existing, got)
		}
		if got := names(t, dir); len(got) != 1 || got[0] != existing {
			t.Errorf("%s: the directory has %v after a refusal", existing, got)
		}
	}
}

func TestKeygenRefusesASymlinkAtTheTarget(t *testing.T) {
	dir := t.TempDir()
	elsewhere := filepath.Join(t.TempDir(), "elsewhere")
	if err := os.Symlink(elsewhere, filepath.Join(dir, "k.sec")); err != nil {
		t.Skip(err)
	}
	code, stdout, stderr := runIn(ready, strings.NewReader(""), "keygen",
		"--secret-out", filepath.Join(dir, "k.sec"), "--public-out", filepath.Join(dir, "k.pub"))
	refused(t, "symlink", code, stdout, stderr)
	if _, err := os.Stat(elsewhere); !errors.Is(err, os.ErrNotExist) {
		t.Error("keygen wrote through a symbolic link")
	}
}

func TestKeygenLeavesNothingOnFailure(t *testing.T) {
	dir := t.TempDir()
	code, stdout, stderr := runIn(ready, strings.NewReader(""), "keygen",
		"--secret-out", filepath.Join(dir, "k.sec"), "--public-out", filepath.Join(dir, "missing", "k.pub"))
	refused(t, "missing directory", code, stdout, stderr)
	if got := names(t, dir); len(got) != 0 {
		t.Errorf("a failed keygen left %v", got)
	}
}

func TestKeygenWithAClosedOutputLeavesNothing(t *testing.T) {
	dir := t.TempDir()
	var errOut bytes.Buffer
	code := run([]string{"keygen", "--secret-out", filepath.Join(dir, "k.sec"), "--public-out", filepath.Join(dir, "k.pub")},
		strings.NewReader(""), brokenWriter{}, &errOut, ready)
	if code != 2 {
		t.Errorf("exit %d", code)
	}
	if got := names(t, dir); len(got) != 0 {
		t.Errorf("exit 2 and yet the directory has %v", got)
	}
}

func TestKeygenRefusesOnePathForBothFiles(t *testing.T) {
	path := filepath.Join(t.TempDir(), "k")
	code, stdout, stderr := runIn(ready, strings.NewReader(""), "keygen", "--secret-out", path, "--public-out", path)
	refused(t, "same path", code, stdout, stderr)
	if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
		t.Error("a file was made")
	}
}

func TestSignThenVerify(t *testing.T) {
	secret, public := newKey(t)
	for _, message := range [][]byte{[]byte("the evidence"), {0}, bytes.Repeat([]byte{0, 255, '\n'}, 100000)} {
		signature := signOf(t, secret, message)
		if len(signature) != 3309 {
			t.Fatalf("the signature has %d bytes", len(signature))
		}
		sigFile := write(t, "m.sig", signature)
		code, stdout, stderr := runIn(ready, bytes.NewReader(message), "verify", "--public", public, "--signature", sigFile)
		if code != 0 || stdout != "" || stderr != "" {
			t.Errorf("verify: exit %d, stdout %q, stderr %q", code, stdout, stderr)
		}
	}
}

func TestSignIsHedged(t *testing.T) {
	secret, _ := newKey(t)
	if bytes.Equal(signOf(t, secret, []byte("m")), signOf(t, secret, []byte("m"))) {
		t.Error("two signatures of one message are equal: the signing is not hedged")
	}
}

func TestVerifyRejectsAChangedMessage(t *testing.T) {
	secret, public := newKey(t)
	_, otherPublic := newKey(t)
	signature := signOf(t, secret, []byte("the evidence"))
	sigFile := write(t, "m.sig", signature)
	changed := append([]byte{}, signature...)
	changed[100] ^= 1
	cases := []struct {
		name, public, sigFile, message string
	}{
		{"changed message", public, sigFile, "the evidence."},
		{"another key", otherPublic, sigFile, "the evidence"},
		{"changed signature", public, write(t, "c.sig", changed), "the evidence"},
	}
	for _, c := range cases {
		code, stdout, stderr := runIn(ready, strings.NewReader(c.message), "verify", "--public", c.public, "--signature", c.sigFile)
		if code != 1 || stdout != "" {
			t.Errorf("%s: exit %d, stdout %q", c.name, code, stdout)
		}
		if !strings.HasPrefix(stderr, "asclepius-signer: ") || strings.Count(stderr, "\n") != 1 {
			t.Errorf("%s: stderr %q", c.name, stderr)
		}
	}
}

func TestSignCarriesItsOwnInfo(t *testing.T) {
	secret, _ := newKey(t)
	code, stdout, _ := runIn(ready, strings.NewReader("m"), "sign", "--secret", secret, "--expect-build", CertifiedBuild)
	if code != 0 || strings.Count(stdout, "\n") != 1 {
		t.Fatalf("exit %d, stdout %q", code, stdout)
	}
	var doc map[string]any
	if err := json.Unmarshal([]byte(stdout), &doc); err != nil {
		t.Fatal(err)
	}
	if len(doc) != len(infoKeys)+1 {
		t.Errorf("keys: %v", doc)
	}
	for _, key := range infoKeys {
		if _, ok := doc[key]; !ok {
			t.Errorf("the answer has no %q", key)
		}
	}
	if doc["module_build"] != CertifiedBuild || doc["ready"] != true || doc["platform"] != "linux/amd64" {
		t.Errorf("answer: %v", doc)
	}
	seed, _ := os.ReadFile(secret)
	if strings.Contains(stdout, base64.StdEncoding.EncodeToString(seed)) {
		t.Error("the secret key is on standard output")
	}
}

func TestSignRefusesAnotherExpectedBuild(t *testing.T) {
	secret, _ := newKey(t)
	for _, expect := range []string{"v1.26.0", "", "latest", CertifiedBuild + " "} {
		code, stdout, stderr := runIn(ready, strings.NewReader("m"), "sign", "--secret", secret, "--expect-build", expect)
		refused(t, "expect "+expect, code, stdout, stderr)
		if !strings.Contains(stderr, CertifiedBuild) {
			t.Errorf("the refusal does not name the build of the program: %q", stderr)
		}
	}
}

func TestEveryKeyOperationRefusesWhenNotReady(t *testing.T) {
	secret, public := newKey(t)
	sigFile := write(t, "m.sig", signOf(t, secret, []byte("m")))
	for _, c := range notReady() {
		dir := t.TempDir()
		operations := map[string][]string{
			"keygen": {"keygen", "--secret-out", filepath.Join(dir, "k.sec"), "--public-out", filepath.Join(dir, "k.pub")},
			"sign":   {"sign", "--secret", secret, "--expect-build", c.env.BuildSetting},
			"verify": {"verify", "--public", public, "--signature", sigFile},
		}
		for name, args := range operations {
			code, stdout, stderr := runIn(c.env, strings.NewReader("m"), args...)
			refused(t, c.name+" "+name, code, stdout, stderr)
			if !strings.Contains(stderr, c.env.Refusal()) {
				t.Errorf("%s %s: stderr %q does not give the reason %q", c.name, name, stderr, c.env.Refusal())
			}
		}
		if got := names(t, dir); len(got) != 0 {
			t.Errorf("%s: a refused keygen left %v", c.name, got)
		}
	}
}

// zeros gives n bytes and then the end, or an error in place of the end.
type zeros struct {
	n   int
	err error
}

func (z *zeros) Read(p []byte) (int, error) {
	if z.n == 0 {
		if z.err != nil {
			return 0, z.err
		}
		return 0, io.EOF
	}
	n := min(len(p), z.n)
	clear(p[:n])
	z.n -= n
	return n, nil
}

func TestSignOverCapWritesNothing(t *testing.T) {
	secret, public := newKey(t)
	sigFile := write(t, "m.sig", make([]byte, 3309))
	code, stdout, stderr := runIn(ready, &zeros{n: MaxMessage + 1}, "sign", "--secret", secret, "--expect-build", CertifiedBuild)
	refused(t, "sign over the cap", code, stdout, stderr)
	code, stdout, stderr = runIn(ready, &zeros{n: MaxMessage + 1}, "verify", "--public", public, "--signature", sigFile)
	refused(t, "verify over the cap", code, stdout, stderr)
}

func TestSignAtTheCap(t *testing.T) {
	if testing.Short() {
		t.Skip("signs 64 MiB")
	}
	secret, _ := newKey(t)
	code, _, stderr := runIn(ready, &zeros{n: MaxMessage}, "sign", "--secret", secret, "--expect-build", CertifiedBuild)
	if code != 0 {
		t.Errorf("a message of the cap size: exit %d: %s", code, stderr)
	}
}

func TestSignShortReadWritesNothing(t *testing.T) {
	secret, public := newKey(t)
	sigFile := write(t, "m.sig", make([]byte, 3309))
	broken := errors.New("the pipe closed")
	code, stdout, stderr := runIn(ready, &zeros{n: 1000, err: broken}, "sign", "--secret", secret, "--expect-build", CertifiedBuild)
	refused(t, "sign short read", code, stdout, stderr)
	code, stdout, stderr = runIn(ready, &zeros{n: 1000, err: broken}, "verify", "--public", public, "--signature", sigFile)
	refused(t, "verify short read", code, stdout, stderr)
}

func TestSignWithAClosedOutputIsExit2(t *testing.T) {
	secret, _ := newKey(t)
	var errOut bytes.Buffer
	code := run([]string{"sign", "--secret", secret, "--expect-build", CertifiedBuild}, strings.NewReader("m"),
		brokenWriter{}, &errOut, ready)
	if code != 2 {
		t.Errorf("exit %d", code)
	}
}

func TestWrongSizes(t *testing.T) {
	secret, public := newKey(t)
	sigFile := write(t, "m.sig", signOf(t, secret, []byte("m")))
	for _, size := range []int{4032, 31, 33, 0} {
		bad := write(t, "bad.sec", make([]byte, size))
		code, stdout, stderr := runIn(ready, strings.NewReader("m"), "sign", "--secret", bad, "--expect-build", CertifiedBuild)
		refused(t, "secret key size", code, stdout, stderr)
	}
	for _, size := range []int{1951, 1953, 1312, 0} {
		bad := write(t, "bad.pub", make([]byte, size))
		code, stdout, stderr := runIn(ready, strings.NewReader("m"), "verify", "--public", bad, "--signature", sigFile)
		refused(t, "public key size", code, stdout, stderr)
	}
	for _, size := range []int{3308, 3310, 0} {
		bad := write(t, "bad.sig", make([]byte, size))
		code, stdout, stderr := runIn(ready, strings.NewReader("m"), "verify", "--public", public, "--signature", bad)
		refused(t, "signature size", code, stdout, stderr)
	}
}

func TestMissingFilesAreExit2(t *testing.T) {
	secret, public := newKey(t)
	sigFile := write(t, "m.sig", signOf(t, secret, []byte("m")))
	absent := filepath.Join(t.TempDir(), "absent")
	for _, args := range [][]string{
		{"sign", "--secret", absent, "--expect-build", CertifiedBuild},
		{"sign", "--secret", t.TempDir(), "--expect-build", CertifiedBuild},
		{"verify", "--public", absent, "--signature", sigFile},
		{"verify", "--public", public, "--signature", absent},
	} {
		code, stdout, stderr := runIn(ready, strings.NewReader("m"), args...)
		refused(t, strings.Join(args, " "), code, stdout, stderr)
	}
}

// The secret key comes from a file only. No argument form gives another way in.
func TestArgumentsAreStrict(t *testing.T) {
	secret, public := newKey(t)
	sigFile := write(t, "m.sig", signOf(t, secret, []byte("m")))
	dir := t.TempDir()
	for _, args := range [][]string{
		{"keygen"},
		{"keygen", "--secret-out", filepath.Join(dir, "a")},
		{"keygen", "--secret-out", filepath.Join(dir, "a"), "--public-out"},
		{"keygen", "--secret-out", filepath.Join(dir, "a"), "--public-out", filepath.Join(dir, "b"), "--force", "1"},
		{"keygen", "--secret-out", filepath.Join(dir, "a"), "--secret-out", filepath.Join(dir, "b")},
		{"keygen", "--secret-out", "", "--public-out", filepath.Join(dir, "b")},
		{"sign", "--secret", secret},
		{"sign", "--expect-build", CertifiedBuild},
		{"sign", "--secret", secret, "--expect-build", CertifiedBuild, "extra"},
		{"sign", "--secret=" + secret, "--expect-build", CertifiedBuild},
		{"sign", "--secret", secret, "--expect-build", CertifiedBuild, "--context", "c"},
		{"verify", "--public", public},
		{"verify", "--public", public, "--signature", sigFile, "--secret", secret},
	} {
		code, stdout, stderr := runIn(ready, strings.NewReader("m"), args...)
		refused(t, strings.Join(args, " "), code, stdout, stderr)
	}
	if got := names(t, dir); len(got) != 0 {
		t.Errorf("a refused command left %v", got)
	}
}

func TestKeygenKeepsFilesWhoseNamesStartWithADot(t *testing.T) {
	dir := t.TempDir()
	code, _, stderr := runIn(ready, strings.NewReader(""), "keygen",
		"--secret-out", filepath.Join(dir, ".k.sec"), "--public-out", filepath.Join(dir, ".k.pub"))
	if code != 0 {
		t.Fatalf("exit %d: %s", code, stderr)
	}
	if got := names(t, dir); len(got) != 2 || got[0] != ".k.pub" || got[1] != ".k.sec" {
		t.Errorf("the directory has %v", got)
	}
}

// A closed standard input reads as an empty message. No statement and no pack is empty.
func TestAnEmptyMessageIsRefused(t *testing.T) {
	secret, public := newKey(t)
	sigFile := write(t, "m.sig", signOf(t, secret, []byte("m")))
	code, stdout, stderr := runIn(ready, strings.NewReader(""), "sign", "--secret", secret, "--expect-build", CertifiedBuild)
	refused(t, "sign", code, stdout, stderr)
	if !strings.Contains(stderr, "empty") {
		t.Errorf("stderr %q", stderr)
	}
	code, stdout, stderr = runIn(ready, strings.NewReader(""), "verify", "--public", public, "--signature", sigFile)
	refused(t, "verify", code, stdout, stderr)
}

func TestKeygenNamesTheFileThatExists(t *testing.T) {
	dir := t.TempDir()
	old := filepath.Join(dir, "k.pub")
	if err := os.WriteFile(old, []byte("old"), 0o600); err != nil {
		t.Fatal(err)
	}
	_, _, stderr := runIn(ready, strings.NewReader(""), "keygen", "--secret-out", filepath.Join(dir, "k.sec"), "--public-out", old)
	if !strings.Contains(stderr, old+" exists: the program does not replace a file") || strings.Contains(stderr, ".tmp-") {
		t.Errorf("stderr %q", stderr)
	}
}

// A file system with no hard links (FAT, exFAT, some network mounts): keygen makes the final
// name with an exclusive create.
func TestKeygenOnAFileSystemWithNoHardLinks(t *testing.T) {
	for _, errno := range []syscall.Errno{syscall.EPERM, syscall.ENOTSUP, syscall.EOPNOTSUPP, syscall.ENOSYS} {
		linkFile = func(from, to string) error { return &os.LinkError{Op: "link", Old: from, New: to, Err: errno} }
		t.Cleanup(func() { linkFile = os.Link })
		dir := t.TempDir()
		secret, public := filepath.Join(dir, "k.sec"), filepath.Join(dir, "k.pub")
		code, _, stderr := runIn(ready, strings.NewReader(""), "keygen", "--secret-out", secret, "--public-out", public)
		if code != 0 {
			t.Fatalf("%v: exit %d: %s", errno, code, stderr)
		}
		if got := names(t, dir); len(got) != 2 {
			t.Errorf("%v: the directory has %v", errno, got)
		}
		for path, want := range map[string]os.FileMode{secret: 0o600, public: 0o644} {
			if st, _ := os.Stat(path); st.Mode().Perm() != want {
				t.Errorf("%v: %s has mode %o", errno, path, st.Mode().Perm())
			}
		}
		signature := signOf(t, secret, []byte("m"))
		if code, _, _ := runIn(ready, strings.NewReader("m"), "verify", "--public", public, "--signature", write(t, "s", signature)); code != 0 {
			t.Errorf("%v: the key pair does not verify", errno)
		}
		// It still does not replace a file, and a failure leaves nothing.
		other := t.TempDir()
		if err := os.WriteFile(filepath.Join(other, "k.pub"), []byte("old"), 0o600); err != nil {
			t.Fatal(err)
		}
		code, stdout, stderr := runIn(ready, strings.NewReader(""), "keygen",
			"--secret-out", filepath.Join(other, "k.sec"), "--public-out", filepath.Join(other, "k.pub"))
		refused(t, "existing file, no hard links", code, stdout, stderr)
		if got := names(t, other); len(got) != 1 {
			t.Errorf("%v: after a refusal the directory has %v", errno, got)
		}
		if got, _ := os.ReadFile(filepath.Join(other, "k.pub")); string(got) != "old" {
			t.Errorf("%v: the old file changed", errno)
		}
	}
}

func TestKeygenGivesAnotherLinkErrorAsItIs(t *testing.T) {
	linkFile = func(from, to string) error { return &os.LinkError{Op: "link", Old: from, New: to, Err: syscall.EIO} }
	t.Cleanup(func() { linkFile = os.Link })
	dir := t.TempDir()
	code, stdout, stderr := runIn(ready, strings.NewReader(""), "keygen",
		"--secret-out", filepath.Join(dir, "k.sec"), "--public-out", filepath.Join(dir, "k.pub"))
	refused(t, "link error", code, stdout, stderr)
	if got := names(t, dir); len(got) != 0 {
		t.Errorf("the directory has %v", got)
	}
}

// A file system that cannot keep the mode 0600 (FAT with an open mount mask): no secret key there.
func TestKeygenRefusesWhenTheSecretKeyCannotBePrivate(t *testing.T) {
	chmodFile = func(f *os.File, _ os.FileMode) error { f.Chmod(0o644); return syscall.EPERM }
	t.Cleanup(func() { chmodFile = (*os.File).Chmod })
	dir := t.TempDir()
	code, stdout, stderr := runIn(ready, strings.NewReader(""), "keygen",
		"--secret-out", filepath.Join(dir, "k.sec"), "--public-out", filepath.Join(dir, "k.pub"))
	refused(t, "open mode", code, stdout, stderr)
	if !strings.Contains(stderr, "cannot keep the secret key private") {
		t.Errorf("stderr %q", stderr)
	}
	if got := names(t, dir); len(got) != 0 {
		t.Errorf("the directory has %v", got)
	}
}

// A file system that refuses chmod and keeps each file private (FAT with a private mount mask).
func TestKeygenWorksWhenChmodIsRefusedAndTheFilesArePrivate(t *testing.T) {
	chmodFile = func(*os.File, os.FileMode) error { return syscall.EPERM }
	t.Cleanup(func() { chmodFile = (*os.File).Chmod })
	dir := t.TempDir()
	code, _, stderr := runIn(ready, strings.NewReader(""), "keygen",
		"--secret-out", filepath.Join(dir, "k.sec"), "--public-out", filepath.Join(dir, "k.pub"))
	if code != 0 {
		t.Fatalf("exit %d: %s", code, stderr)
	}
	if st, _ := os.Stat(filepath.Join(dir, "k.sec")); st.Mode().Perm()&0o077 != 0 {
		t.Errorf("the secret key has mode %o", st.Mode().Perm())
	}
}
