// lego-dns-paneldns — exec-compatible ACME DNS-01 hook for PanelDNS.
//
// Used as the EXEC_PATH binary for lego's exec DNS provider:
//
//	PANELDNS_URL=https://app.paneldns.com \
//	PANELDNS_TOKEN='12|pdns_xxxx' \
//	EXEC_PATH=/usr/local/bin/lego-dns-paneldns \
//	lego --dns exec --dns.resolvers 1.1.1.1 --email you@example.com \
//	     --domains "*.example.com" run
//
// Arguments passed by lego (default mode):
//
//	present <fqdn> <value>   create the TXT record
//	cleanup <fqdn> <value>   delete the TXT record
//
// With EXEC_MODE=RAW lego passes the domain, token and key authorisation instead:
//
//	present -- <domain> <token> <keyAuth>
//	cleanup -- <domain> <token> <keyAuth>
package main

import (
	"fmt"
	"os"

	"github.com/hostingsimple/lego-dns-paneldns/paneldns"
)

// version is set at build time by GoReleaser (-X main.version=...).
var version = "dev"

func main() {
	if len(os.Args) == 2 && (os.Args[1] == "--version" || os.Args[1] == "version") {
		fmt.Println("lego-dns-paneldns", version)
		return
	}
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintf(os.Stderr, "lego-dns-paneldns: %v\n", err)
		os.Exit(1)
	}
}

func run(args []string) error {
	const usage = "usage: lego-dns-paneldns <present|cleanup> <fqdn> <value>\n" +
		"       lego-dns-paneldns <present|cleanup> -- <domain> <token> <keyAuth>"

	if len(args) < 3 {
		return fmt.Errorf("missing arguments\n%s", usage)
	}
	action := args[0]
	if action != "present" && action != "cleanup" {
		return fmt.Errorf("unknown action %q\n%s", action, usage)
	}

	p, err := paneldns.NewDNSProvider()
	if err != nil {
		return err
	}

	// EXEC_MODE=RAW
	if args[1] == "--" {
		if len(args) != 5 {
			return fmt.Errorf("RAW mode needs <domain> <token> <keyAuth>\n%s", usage)
		}
		domain, token, keyAuth := args[2], args[3], args[4]
		if action == "present" {
			return p.Present(domain, token, keyAuth)
		}
		return p.CleanUp(domain, token, keyAuth)
	}

	if len(args) != 3 {
		return fmt.Errorf("unexpected arguments\n%s", usage)
	}
	fqdn, value := args[1], args[2]
	if action == "present" {
		return p.ExecPresent(fqdn, value)
	}
	return p.ExecCleanup(fqdn, value)
}
