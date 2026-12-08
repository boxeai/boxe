// Package crd embeds the generated CustomResourceDefinitions, so that boxectl
// checks policies against the schema the API server enforces without a
// cluster. `make generate` rewrites the YAML; kubectl and envtest read only
// the .yaml files in this directory.
package crd

import _ "embed"

// EgressPolicies is the EgressPolicy CustomResourceDefinition manifest.
//
//go:embed boxe.boxeai.github.io_egresspolicies.yaml
var EgressPolicies []byte

// IngressPolicies is the IngressPolicy CustomResourceDefinition manifest.
//
//go:embed boxe.boxeai.github.io_ingresspolicies.yaml
var IngressPolicies []byte

// Sandboxes is the boxe Sandbox CustomResourceDefinition manifest.
//
//go:embed boxe.boxeai.github.io_sandboxes.yaml
var Sandboxes []byte

// SandboxClasses is the SandboxClass CustomResourceDefinition manifest.
//
//go:embed boxe.boxeai.github.io_sandboxclasses.yaml
var SandboxClasses []byte
