// Command asclepius-signer makes ML-DSA-65 keys, signs and verifies with the Go Cryptographic
// Module. The tool asclepius calls it. It refuses each key operation unless it is a build of
// the certified source archive and FIPS 140-3 mode is on.
package main

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
)

func main() {
	os.Exit(run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr, readEnv()))
}

// run is the whole program. Exit 0: done. Exit 2: a refusal or an error, with one line on
// standard error and no byte on standard output.
func run(args []string, stdin io.Reader, stdout, stderr io.Writer, env Env) int {
	fail := func(format string, a ...any) int {
		fmt.Fprintf(stderr, Program+": "+format+"\n", a...)
		return 2
	}
	if len(args) == 0 {
		return fail("no command: use info")
	}
	switch args[0] {
	case "info":
		if len(args) != 1 {
			return fail("info takes no argument")
		}
		answer, err := json.Marshal(env.Info())
		if err != nil {
			return fail("%v", err)
		}
		if _, err := stdout.Write(append(answer, '\n')); err != nil {
			return fail("%v", err)
		}
		return 0
	}
	return fail("unknown command %q", args[0])
}
