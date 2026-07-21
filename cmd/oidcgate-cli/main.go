package main

import (
	"fmt"
	"os"
)

var version = "dev"

func main() {
	if len(os.Args) == 2 && os.Args[1] == "version" {
		fmt.Println(version)
		return
	}
	fmt.Fprintln(os.Stderr, "oidcgate-cli: device-flow commands are planned for the next vertical slice")
	fmt.Fprintln(os.Stderr, "usage: oidcgate-cli version")
	os.Exit(2)
}
