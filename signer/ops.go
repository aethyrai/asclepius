package main

import (
	"crypto/mldsa"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"syscall"
)

// The sizes of ML-DSA-65 in this program. A secret key file holds the 32-byte seed.
const (
	secretKeySize = mldsa.PrivateKeySize
	publicKeySize = mldsa.MLDSA65PublicKeySize
	signatureSize = mldsa.MLDSA65SignatureSize
)

// errNotValid is the one error that is not exit 2: the signature does not fit.
var errNotValid = errors.New("the signature is not valid")

// flags reads "--name value" pairs. Each name of want must be there one time, and no other
// argument is accepted. So a secret key has one way in: a file, by its path.
func flags(args []string, want ...string) (map[string]string, error) {
	got := map[string]string{}
	if len(args) != 2*len(want) {
		return nil, fmt.Errorf("want %d options with one value each", len(want))
	}
	for i := 0; i < len(args); i += 2 {
		name := args[i]
		known := false
		for _, w := range want {
			known = known || name == "--"+w
		}
		if _, twice := got[name]; !known || twice {
			return nil, fmt.Errorf("the option %q is unknown or is there two times", name)
		}
		got[name] = args[i+1]
	}
	for _, w := range want {
		if got["--"+w] == "" && w != "expect-build" {
			return nil, fmt.Errorf("the option --%s has no value", w)
		}
	}
	return got, nil
}

// readExact reads a file that must have size bytes.
func readExact(path string, size int, what string) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, int64(size)+1))
	if err != nil {
		return nil, err
	}
	if len(data) != size {
		return nil, fmt.Errorf("%s: not %s of %s: the file does not have %d bytes", path, what, Algorithm, size)
	}
	return data, nil
}

// readMessage reads the whole message. A message over the cap and a read that fails are
// errors: the program never works on a part of a message.
func readMessage(stdin io.Reader) ([]byte, error) {
	message, err := io.ReadAll(io.LimitReader(stdin, MaxMessage+1))
	if err != nil {
		return nil, fmt.Errorf("the message: %w", err)
	}
	if len(message) > MaxMessage {
		return nil, fmt.Errorf("the message is larger than %d bytes", MaxMessage)
	}
	// A closed standard input reads as no byte. No statement and no rule pack is empty.
	if len(message) == 0 {
		return nil, errors.New("the message is empty")
	}
	return message, nil
}

// verifyMessage reports if signature is a signature of message by the public key.
// The error is for input that is not a key or a signature of ML-DSA-65.
func verifyMessage(public, message, signature []byte, context string) (bool, error) {
	if len(signature) != signatureSize {
		return false, fmt.Errorf("the signature does not have %d bytes", signatureSize)
	}
	key, err := mldsa.NewPublicKey(mldsa.MLDSA65(), public)
	if err != nil {
		return false, err
	}
	return mldsa.Verify(key, message, signature, &mldsa.Options{Context: context}) == nil, nil
}

// The tests put their own functions here: a file system with no hard links, or one that refuses chmod.
var (
	linkFile  = os.Link
	chmodFile = (*os.File).Chmod
)

// fill writes data to a new file and sets its mode. A secret key must end private: a file system
// that cannot keep the mode 0600 (FAT with an open mount mask) gets no secret key.
func fill(f *os.File, data []byte, mode os.FileMode) error {
	_, err := f.Write(data)
	if err == nil {
		// Some file systems refuse chmod. What counts is the mode that the file has, below.
		_ = chmodFile(f, mode)
		var st os.FileInfo
		if st, err = f.Stat(); err == nil && mode&0o077 == 0 && st.Mode().Perm()&0o077 != 0 {
			err = fmt.Errorf("this file system cannot keep the secret key private: the file has the mode %04o",
				st.Mode().Perm())
		}
	}
	if err == nil {
		err = f.Sync()
	}
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	return err
}

// writeNew writes data to a new temporary file beside path and gives its name.
func writeNew(path string, data []byte, mode os.FileMode) (string, error) {
	random := make([]byte, 8)
	if _, err := rand.Read(random); err != nil {
		return "", err
	}
	tmp := filepath.Join(filepath.Dir(path), "."+filepath.Base(path)+".tmp-"+hex.EncodeToString(random))
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return "", err
	}
	if err := fill(f, data, mode); err != nil {
		os.Remove(tmp)
		return "", err
	}
	return tmp, nil
}

// place gives the complete temporary file its final name. It never replaces a file. A link does
// that in one step. Where the file system has no hard links, an exclusive create does it.
func place(tmp, path string, data []byte, mode os.FileMode) error {
	exists := fmt.Errorf("%s exists: the program does not replace a file", path)
	err := linkFile(tmp, path)
	switch {
	case err == nil:
		return nil
	case errors.Is(err, fs.ErrExist):
		return exists
	case !errors.Is(err, syscall.EPERM) && !errors.Is(err, syscall.ENOTSUP) &&
		!errors.Is(err, syscall.EOPNOTSUPP) && !errors.Is(err, syscall.ENOSYS):
		return err
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if errors.Is(err, fs.ErrExist) {
		return exists
	}
	if err != nil {
		return err
	}
	if err := fill(f, data, mode); err != nil {
		os.Remove(path)
		return err
	}
	return nil
}

// keygen makes the two key files, or no file. answer goes to standard output at the end.
func keygen(secretOut, publicOut string, answer []byte, stdout io.Writer) (err error) {
	if filepath.Clean(secretOut) == filepath.Clean(publicOut) {
		return errors.New("the secret key and the public key need two different files")
	}
	key, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		return err
	}
	targets := []struct {
		path string
		data []byte
		mode os.FileMode
	}{{secretOut, key.Bytes(), 0o600}, {publicOut, key.PublicKey().Bytes(), 0o644}}
	var temporary, final []string
	defer func() {
		for _, name := range temporary {
			os.Remove(name)
		}
		if err != nil {
			for _, name := range final {
				os.Remove(name)
			}
		}
	}()
	for _, target := range targets {
		tmp, err := writeNew(target.path, target.data, target.mode)
		if err != nil {
			return err
		}
		temporary = append(temporary, tmp)
	}
	for i, target := range targets {
		if err := place(temporary[i], target.path, target.data, target.mode); err != nil {
			return err
		}
		final = append(final, target.path)
	}
	_, err = stdout.Write(answer)
	return err
}

// sign gives the answer of the command sign: the info of this program and the signature.
func sign(secretPath string, stdin io.Reader, info Info) ([]byte, error) {
	seed, err := readExact(secretPath, secretKeySize, "a secret key")
	if err != nil {
		return nil, err
	}
	key, err := mldsa.NewPrivateKey(mldsa.MLDSA65(), seed)
	if err != nil {
		return nil, err
	}
	message, err := readMessage(stdin)
	if err != nil {
		return nil, err
	}
	// Hedged signing, the external interface, an empty context string.
	signature, err := key.Sign(nil, message, &mldsa.Options{})
	if err != nil {
		return nil, err
	}
	// The program gives no signature that it cannot verify. No test reaches the refusal below:
	// it needs a fault in the module or in the machine.
	if ok, err := verifyMessage(key.PublicKey().Bytes(), message, signature, ""); err != nil || !ok {
		return nil, errors.New("the new signature does not verify")
	}
	answer, err := json.Marshal(struct {
		Info
		Signature string `json:"signature"`
	}{info, base64.StdEncoding.EncodeToString(signature)})
	if err != nil {
		return nil, err
	}
	return append(answer, '\n'), nil
}

// verify gives nil for a valid signature, errNotValid for one that does not fit, and
// another error for input that it cannot use.
func verify(publicPath, signaturePath string, stdin io.Reader) error {
	public, err := readExact(publicPath, publicKeySize, "a public key")
	if err != nil {
		return err
	}
	signature, err := readExact(signaturePath, signatureSize, "a signature")
	if err != nil {
		return err
	}
	message, err := readMessage(stdin)
	if err != nil {
		return err
	}
	ok, err := verifyMessage(public, message, signature, "")
	if err != nil {
		return err
	}
	if !ok {
		return errNotValid
	}
	return nil
}
