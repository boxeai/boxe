package sandboxcli

import (
	"fmt"
	"io"
	"maps"
	"slices"
	"strings"
	"text/tabwriter"
	"time"
)

func printSummary(env Env, f *flags, s Summary) error {
	if f.json() {
		return writeJSON(env.Stdout, s)
	}
	writeSummary(env.Stdout, s)
	return nil
}

func labelsText(l map[string]string) string {
	if len(l) == 0 {
		return "(none)"
	}
	var parts []string
	for _, k := range slices.Sorted(maps.Keys(l)) {
		parts = append(parts, k+"="+l[k])
	}
	return strings.Join(parts, ",")
}

func orDash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}

func writeSummary(w io.Writer, s Summary) {
	tw := tabwriter.NewWriter(w, 0, 4, 2, ' ', 0)
	fmt.Fprintf(tw, "Sandbox:\t%s/%s\n", s.Namespace, s.Name)
	if s.Phase != "" {
		fmt.Fprintf(tw, "Phase:\t%s\n", s.Phase)
	}
	fmt.Fprintf(tw, "Class:\t%s\n", orDash(s.Class))
	if s.Bound {
		fmt.Fprintf(tw, "State:\tbound: Sandbox %s, pod %s on %s (%s)\n", s.Sandbox, s.Pod, orDash(s.Node), orDash(s.PodPhase))
	} else {
		fmt.Fprintf(tw, "State:\t%s\n", s.State)
	}
	fmt.Fprintf(tw, "SPIFFE ID:\t%s\n", s.SPIFFEID)
	switch c := s.Certificate; {
	case c.Issued:
		fmt.Fprintf(tw, "Certificate:\tissued, serial %s, valid until %s\n", c.Serial, c.NotAfter.UTC().Format(time.RFC3339))
	case c.NotAfter != nil:
		fmt.Fprintf(tw, "Certificate:\texpired at %s (serial %s)\n", c.NotAfter.UTC().Format(time.RFC3339), c.Serial)
	case c.Known:
		fmt.Fprintf(tw, "Certificate:\tnot issued\n")
	default:
		fmt.Fprintf(tw, "Certificate:\tunknown\n")
	}
	fmt.Fprintf(tw, "Labels:\t%s\n", labelsText(s.Labels))
	_ = tw.Flush()

	fmt.Fprintln(w, "\nEgress Policies:")
	writePolicies(w, s.EgressPolicies)
	writeWarnings(w, s.Warnings)
}

func writePolicies(w io.Writer, ps []PolicyStatus) {
	if len(ps) == 0 {
		fmt.Fprintln(w, "  (none select this Sandbox)")
		return
	}
	tw := tabwriter.NewWriter(w, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "  NAME\tMODE\tACCEPTED\tREASON")
	for _, p := range ps {
		acc := p.Accepted
		if p.Source == "computed" {
			acc += " (computed)"
		}
		fmt.Fprintf(tw, "  %s\t%s\t%s\t%s\n", p.Name, p.Mode, acc, orDash(reasonText(p)))
	}
	_ = tw.Flush()
}

func writeWarnings(w io.Writer, ws []string) {
	if len(ws) == 0 {
		return
	}
	fmt.Fprintln(w, "\nWarnings:")
	for _, x := range ws {
		fmt.Fprintf(w, "  - %s\n", x)
	}
}

func printList(w io.Writer, ns string, ss []Summary) {
	if len(ss) == 0 {
		fmt.Fprintf(w, "No Sandboxes in namespace %s.\n", ns)
		return
	}
	tw := tabwriter.NewWriter(w, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "NAME\tCLASS\tSTATE\tCERTIFICATE\tEGRESS\tWARNINGS")
	for _, s := range ss {
		cert := "unknown"
		switch {
		case s.Certificate.Issued:
			cert = "issued"
		case s.Certificate.NotAfter != nil:
			cert = "expired"
		case s.Certificate.Known:
			cert = "not issued"
		}
		state := s.State
		if s.Bound {
			state = "Bound"
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%d\n", s.Name, orDash(s.Class), state, cert,
			policyNames(s.EgressPolicies), len(s.Warnings))
	}
	_ = tw.Flush()
}

func policyNames(ps []PolicyStatus) string {
	var n []string
	for _, p := range ps {
		n = append(n, p.Name)
	}
	return orDash(strings.Join(n, ","))
}
