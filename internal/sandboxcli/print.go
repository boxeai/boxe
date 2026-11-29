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
	fmt.Fprintf(tw, "Template:\t%s (warm pool %s)\n", orDash(s.Template), orDash(s.WarmPool))
	fmt.Fprintf(tw, "Creator:\t%s\n", orDash(s.Creator))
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
	writePolicies(w, s.EgressPolicies, true)
	fmt.Fprintln(w, "\nIngress Policies:")
	writePolicies(w, s.IngressPolicies, false)
	fmt.Fprintln(w, "\nIngress hostnames:")
	if len(s.Hostnames) == 0 {
		fmt.Fprintln(w, "  (no declared TCP ports)")
	} else {
		tw = tabwriter.NewWriter(w, 0, 4, 2, ' ', 0)
		fmt.Fprintln(tw, "  PORT\tHOSTNAME\tOPENED BY")
		for _, h := range s.Hostnames {
			by := strings.Join(h.OpenedBy, ",")
			if by == "" {
				by = "(no rule)"
			}
			fmt.Fprintf(tw, "  %d\thttps://%s/\t%s\n", h.Port, h.Host, by)
		}
		_ = tw.Flush()
	}
	writeWarnings(w, s.Warnings)
}

func writePolicies(w io.Writer, ps []PolicyStatus, mode bool) {
	if len(ps) == 0 {
		fmt.Fprintln(w, "  (none select this Sandbox)")
		return
	}
	tw := tabwriter.NewWriter(w, 0, 4, 2, ' ', 0)
	if mode {
		fmt.Fprintln(tw, "  NAME\tMODE\tACCEPTED\tREASON")
	} else {
		fmt.Fprintln(tw, "  NAME\tPORTS\tACCEPTED\tREASON")
	}
	for _, p := range ps {
		col := p.Mode
		if !mode {
			var ports []string
			for _, port := range p.Ports {
				ports = append(ports, fmt.Sprint(port))
			}
			col = orDash(strings.Join(ports, ","))
		}
		acc := p.Accepted
		if p.Source == "computed" {
			acc += " (computed)"
		}
		fmt.Fprintf(tw, "  %s\t%s\t%s\t%s\n", p.Name, col, acc, orDash(reasonText(p)))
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
	fmt.Fprintln(tw, "NAME\tTEMPLATE\tSTATE\tCERTIFICATE\tEGRESS\tINGRESS\tWARNINGS")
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
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\t%d\n", s.Name, orDash(s.Template), state, cert,
			policyNames(s.EgressPolicies), policyNames(s.IngressPolicies), len(s.Warnings))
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

func printTemplates(w io.Writer, t Templates) {
	if t.CanCreate != nil && !*t.CanCreate {
		fmt.Fprintf(w, "You may not create Sandboxes (sandboxes.boxe.samueltorres.github.io) in namespace %s.\n\n", t.Namespace)
	}
	if len(t.Templates) == 0 {
		fmt.Fprintf(w, "No claimable SandboxTemplates in namespace %s.\n", t.Namespace)
		writeWarnings(w, t.Warnings)
		return
	}
	for i, ts := range t.Templates {
		if i > 0 {
			fmt.Fprintln(w)
		}
		tw := tabwriter.NewWriter(w, 0, 4, 2, ' ', 0)
		fmt.Fprintf(tw, "Template:\t%s (warm pool %s)\n", ts.Name, strings.Join(ts.WarmPools, ", "))
		fmt.Fprintf(tw, "Labels:\t%s\n", labelsText(ts.Labels))
		var ports []string
		for _, p := range ts.Ports {
			ports = append(ports, fmt.Sprint(p))
		}
		fmt.Fprintf(tw, "Ports:\t%s\n", orDash(strings.Join(ports, ",")))
		_ = tw.Flush()
		fmt.Fprintln(w, "Egress Policies:")
		writePolicies(w, ts.EgressPolicies, true)
		fmt.Fprintln(w, "Ingress Policies:")
		writePolicies(w, ts.IngressPolicies, false)
		writeWarnings(w, ts.Warnings)
	}
	writeWarnings(w, t.Warnings)
}
