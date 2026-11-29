// Package monitoring embeds the optional alert rules (prometheus-rules.yaml,
// a Prometheus Operator PrometheusRule), so a test can hold every metric and
// label they name to the code. kubectl reads only the .yaml file in this
// directory.
package monitoring

import _ "embed"

// PrometheusRules is the PrometheusRule manifest.
//
//go:embed prometheus-rules.yaml
var PrometheusRules []byte
