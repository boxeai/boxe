package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"text/tabwriter"
	"time"

	"k8s.io/client-go/kubernetes"

	"github.com/boxeai/boxe/internal/installsettings"
	"github.com/boxeai/boxe/internal/sandboxtoken"
)

// runIdentityKeys rotates the token signing keys in the pool Secret:
//
//	keys list                         every key, its state and when it may be retired
//	keys add                          generate a key; published, not signing
//	keys activate --key-id <id>       make it the signing key
//	keys retire --key-id <id> [--force]
//	                                  remove a key that no longer signs, once
//	                                  every token it signed has expired
//
// boxe-identity picks up each change from its informer without a restart.
func runIdentityKeys(ctx context.Context, args []string) error {
	if len(args) == 0 {
		return usageError("usage: boxe identity keys list|add|activate|retire [flags]\n")
	}
	verb := args[0]
	fs := flag.NewFlagSet("identity keys "+verb, flag.ExitOnError)
	var c identityCommon
	c.register(fs)
	keyID := fs.String("key-id", "", "key ID (kid), for activate and retire")
	force := fs.Bool("force", false, "retire: remove the key even if tokens it signed may be unexpired (compromised key)")
	bits := fs.Int("bits", sandboxtoken.KeyBits, "add: RSA key size")
	_ = fs.Parse(args[1:])

	cfg, err := c.config()
	if err != nil {
		return err
	}
	cs, err := kubernetes.NewForConfig(cfg)
	if err != nil {
		return err
	}
	now := time.Now()
	var pool *sandboxtoken.Pool
	switch verb {
	case "list":
		pool, err = sandboxtoken.ReadSecret(ctx, cs, installsettings.Namespace, c.tokenSecret)
	case "add":
		var k *sandboxtoken.Key
		if k, err = sandboxtoken.GenerateKey(*bits, now); err != nil {
			return err
		}
		pool, err = sandboxtoken.UpdateSecret(ctx, cs, installsettings.Namespace, c.tokenSecret, func(p *sandboxtoken.Pool) error { return p.Add(k) })
		if err == nil {
			fmt.Fprintf(os.Stderr, "added %s (not signing); activate it once relying parties have refetched the JWKS\n", k.ID)
		}
	case "activate", "retire":
		if *keyID == "" {
			return errors.New("--key-id is required")
		}
		pool, err = sandboxtoken.UpdateSecret(ctx, cs, installsettings.Namespace, c.tokenSecret, func(p *sandboxtoken.Pool) error {
			if verb == "activate" {
				return p.Activate(*keyID, now)
			}
			return p.Retire(*keyID, now, *force)
		})
	default:
		return fmt.Errorf("unknown keys command %q", verb)
	}
	if err != nil {
		return err
	}
	w := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
	fmt.Fprintln(w, "KID\tSTATE\tBITS\tCREATED\tRETIRE AFTER")
	for _, k := range pool.Keys {
		state, after := "published", "-"
		if k.ID == pool.Active {
			state = "active"
		} else if t := k.RetireAfter(); !t.IsZero() {
			after = t.UTC().Format(time.RFC3339)
		}
		fmt.Fprintf(w, "%s\t%s\t%d\t%s\t%s\n", k.ID, state, k.SigningKey.N.BitLen(), k.CreatedAt.UTC().Format(time.RFC3339), after)
	}
	return w.Flush()
}
