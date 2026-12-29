// Command bok runs a Nebula node whose packets look like random data.
package main

import (
	"flag"
	"fmt"
	"os"

	"github.com/slackhq/nebula"
	"github.com/slackhq/nebula/udp"
)

// version is set by the makefile.
var version = "unknown"

// The hook exists only in the patched Nebula, so a build without the patch fails
// here. It stays unset, and nebula.Main refuses to run without it. The reference
// to nebula.Main puts the package that the patch changes into vendor/.
var (
	_ = nebula.Main
	_ = &udp.WrapListener
)

func main() {
	printVersion := flag.Bool("version", false, "print the version and exit")
	flag.Parse()

	if *printVersion {
		fmt.Println(version)
		return
	}
	fmt.Fprintln(os.Stderr, "bok: this development build has no function yet")
	os.Exit(1)
}
