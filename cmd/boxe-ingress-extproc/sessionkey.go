package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/tools/clientcmd"

	"github.com/samueltorres/boxe/internal/personauth"
)

const sessionKeyHelp = `usage: boxe-ingress-extproc session-key list|add|activate|retire [flags]

Rotates the People session key in Secret boxe-ingress-session-key, from an
operator's kubeconfig, without logging anyone out:

  add       put a new key in next: every replica opens with it, none seals
  activate  after --propagation (every replica has the new key), make it the
            sealing key and keep the old one as previous
  retire    after --session-ttl (every value the old key sealed has
            expired), drop the previous key
  list      show which keys the Secret holds and when the last steps ran

boxe-ingress picks up each step within a minute or two, without a restart.
--force skips the waits; a forced retire logs out everyone whose session
the previous key sealed.`

func runSessionKey(ctx context.Context, args []string) error {
	if len(args) == 0 {
		fmt.Fprintln(os.Stderr, sessionKeyHelp)
		os.Exit(2)
	}
	cmd := args[0]
	fs := flag.NewFlagSet("session-key "+cmd, flag.ExitOnError)
	kubeconfig := fs.String("kubeconfig", "", "kubeconfig file (default: the usual loading rules)")
	kctx := fs.String("context", "", "kubeconfig context")
	ns := fs.String("namespace", "boxe-system", "namespace of the Secret")
	name := fs.String("secret", "boxe-ingress-session-key", "the session key Secret")
	propagation := fs.Duration("propagation", 2*time.Minute, "activate refuses until this long after add: the kubelet's Secret refresh plus boxe-ingress's reload")
	ttl := fs.Duration("session-ttl", personauth.DefaultSessionTTL, "retire refuses until this long after activate: boxe-ingress's --session-ttl")
	force := fs.Bool("force", false, "skip the waits")
	_ = fs.Parse(args[1:])

	rules := clientcmd.NewDefaultClientConfigLoadingRules()
	rules.ExplicitPath = *kubeconfig
	cfg, err := clientcmd.NewNonInteractiveDeferredLoadingClientConfig(rules, &clientcmd.ConfigOverrides{CurrentContext: *kctx}).ClientConfig()
	if err != nil {
		return err
	}
	cs, err := kubernetes.NewForConfig(cfg)
	if err != nil {
		return err
	}
	secrets := cs.CoreV1().Secrets(*ns)
	s, err := secrets.Get(ctx, *name, metav1.GetOptions{})
	if err != nil {
		return err
	}
	now := time.Now()
	var data map[string][]byte
	var ann map[string]string
	switch cmd {
	case "list":
		r, err := personauth.RingFromData(s.Data)
		if err != nil {
			return err
		}
		fmt.Printf("active:   yes\nnext:     %v\nprevious: %v\nadded:    %s\nactivated: %s\n", len(r.Next) > 0, len(r.Previous) > 0,
			orDash(s.Annotations[personauth.AnnotationAddedAt]), orDash(s.Annotations[personauth.AnnotationActivatedAt]))
		return nil
	case "add":
		data, ann, err = personauth.Add(s.Data, s.Annotations, now)
	case "activate":
		data, ann, err = personauth.Activate(s.Data, s.Annotations, now, *propagation, *force)
	case "retire":
		data, ann, err = personauth.Retire(s.Data, s.Annotations, now, *ttl, *force)
	default:
		return errors.New(sessionKeyHelp)
	}
	if err != nil {
		return fmt.Errorf("%s: %w", cmd, err)
	}
	s.Data, s.Annotations = data, ann
	// The update carries the resourceVersion read above: a concurrent
	// change makes it fail rather than be lost.
	if _, err := secrets.Update(ctx, s, metav1.UpdateOptions{}); err != nil {
		return err
	}
	fmt.Printf("%s: done; boxe-ingress picks it up within a minute or two\n", cmd)
	return nil
}

func orDash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}
