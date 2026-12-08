// Command asclepius-signer makes ML-DSA-65 keys, signs and verifies with the Go Cryptographic
// Module. The tool asclepius calls it. It refuses each key operation unless it is a build of
// the certified source archive and FIPS 140-3 mode is on.
//
//	asclepius-signer info
//	asclepius-signer keygen --secret-out FILE --public-out FILE
//	asclepius-signer sign --secret FILE --expect-build BUILD     (the message on standard input)
//	asclepius-signer verify --public FILE --signature FILE        (the message on standard input)
package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
)

func main() {
	os.Exit(run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr, readEnv()))
}

// run is the whole program. Exit 0: done. Exit 1: verify found a signature that is not valid.
// Exit 2: a refusal or an error. On exit 1 and exit 2 there is one line on standard error and
// no byte on standard output: an answer is whole or absent.
func run(args []string, stdin io.Reader, stdout, stderr io.Writer, env Env) int {
	fail := func(err error) int {
		fmt.Fprintf(stderr, "%s: %v\n", Program, err)
		if errors.Is(err, errNotValid) {
			return 1
		}
		return 2
	}
	if len(args) == 0 {
		return fail(errors.New("no command: use info, keygen, sign or verify"))
	}
	command, rest := args[0], args[1:]
	switch command {
	case "info", "keygen", "sign", "verify":
	default:
		return fail(fmt.Errorf("unknown command %q", command))
	}
	info, err := json.Marshal(env.Info())
	if err != nil {
		return fail(err)
	}
	info = append(info, '\n')
	if command == "info" {
		// info reports. It never refuses.
		if len(rest) != 0 {
			return fail(errors.New("info takes no argument"))
		}
		if _, err := stdout.Write(info); err != nil {
			return fail(err)
		}
		return 0
	}
	// Before any key operation: the checks of check.go.
	if reason := env.Refusal(); reason != "" {
		return fail(errors.New(reason))
	}
	switch command {
	case "keygen":
		opts, err := flags(rest, "secret-out", "public-out")
		if err != nil {
			return fail(fmt.Errorf("keygen: %w", err))
		}
		if err := keygen(opts["--secret-out"], opts["--public-out"], info, stdout); err != nil {
			return fail(fmt.Errorf("keygen: %w", err))
		}
	case "sign":
		opts, err := flags(rest, "secret", "expect-build")
		if err != nil {
			return fail(fmt.Errorf("sign: %w", err))
		}
		// The caller put a build into its statement. The program signs for its own build only.
		if expect := opts["--expect-build"]; expect != env.BuildSetting {
			return fail(fmt.Errorf("sign: the caller expects the module build %q and this program is a build of %s",
				expect, env.BuildSetting))
		}
		answer, err := sign(opts["--secret"], stdin, env.Info())
		if err != nil {
			return fail(fmt.Errorf("sign: %w", err))
		}
		if _, err := stdout.Write(answer); err != nil {
			return fail(err)
		}
	case "verify":
		opts, err := flags(rest, "public", "signature")
		if err != nil {
			return fail(fmt.Errorf("verify: %w", err))
		}
		if err := verify(opts["--public"], opts["--signature"], stdin); err != nil {
			if errors.Is(err, errNotValid) {
				return fail(err)
			}
			return fail(fmt.Errorf("verify: %w", err))
		}
	}
	return 0
}
