package main

import (
	"flag"
	"fmt"
	"os"

	huproxy "github.com/ThomasHabets/huproxy/lib"
)

func main() {
	version := flag.Bool("version", false, "Print the version and exit.")
	out := flag.String("out", "huproxy", "Prefix for the generated key files (<out>.key and <out>.pub).")
	flag.Parse()
	if *version {
		fmt.Println(huproxy.Version)
		return
	}
	pub, err := huproxy.GenerateKeyPair(*out+".key", *out+".pub")
	if err != nil {
		fmt.Fprintf(os.Stderr, "huproxy-keygen: %v\n", err)
		os.Exit(1)
	}
	fmt.Printf("Private key: %s.key (mode 0600)\nPublic key:  %s.pub\n%s\n", *out, *out, pub)
}
