// Command labserve runs one lab TLS server on 127.0.0.1 for the demo. It
// prints its address and runs until it is told to stop, or for --for.
//
// Experimental. Not audited. Not for production use.
package main

import (
	"context"
	"crypto/tls"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"quantalens/internal/lab"
)

var groups = map[string]tls.CurveID{
	"X25519MLKEM768": tls.X25519MLKEM768, "SecP256r1MLKEM768": tls.SecP256r1MLKEM768,
	"SecP384r1MLKEM1024": tls.SecP384r1MLKEM1024, "X25519": tls.X25519,
	"secp256r1": tls.CurveP256, "secp384r1": tls.CurveP384,
}

func main() {
	port := flag.Uint("port", 0, "port on 127.0.0.1; 0 takes a free one")
	names := flag.String("groups", "X25519MLKEM768,X25519", "key exchange groups, separated by commas")
	life := flag.Duration("for", 2*time.Minute, "stop by itself after this time")
	flag.Parse()
	if err := run(*port, *names, *life); err != nil {
		fmt.Fprintf(os.Stderr, "labserve: %v\n", err)
		os.Exit(1)
	}
}

func run(port uint, names string, life time.Duration) error {
	if port > 65535 || flag.NArg() > 0 {
		return fmt.Errorf("bad port or argument")
	}
	var ids []tls.CurveID
	for _, name := range strings.Split(names, ",") {
		id, ok := groups[name]
		if !ok {
			return fmt.Errorf("unknown group %q", name)
		}
		ids = append(ids, id)
	}
	ctx, cancel := context.WithTimeout(context.Background(), life)
	defer cancel()
	ctx, done := signal.NotifyContext(ctx, os.Interrupt, syscall.SIGTERM)
	defer done()
	addr, stop, err := lab.StartTLSOn(uint16(port), ids, tls.VersionTLS13)
	if err != nil {
		return err
	}
	defer stop()
	fmt.Println(addr)
	<-ctx.Done()
	return nil
}
