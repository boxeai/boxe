{{/*
boxe.checks, included by settings.yaml: a release in another namespace fails
to render, because component SPIFFE IDs, Secret names and the admission
policies all name boxe-system.
*/}}
{{- define "boxe.checks" -}}
{{- if ne .Release.Namespace "boxe-system" -}}
{{- fail (printf "boxe installs into namespace boxe-system only, not %q: helm install --namespace boxe-system" .Release.Namespace) -}}
{{- end -}}
{{- end -}}

{{/*
boxe.image: the image of one boxe component, (list . "<name>").
*/}}
{{- define "boxe.image" -}}
{{- $root := index . 0 -}}
{{- printf "%s/%s:%s" $root.Values.image.registry (index . 1) (include "boxe.imageTag" $root) -}}
{{- end -}}

{{- define "boxe.imageTag" -}}
{{- .Values.image.tag | default .Chart.AppVersion -}}
{{- end -}}

{{/*
boxe.platformPlacement: nodeSelector, tolerations and affinity of every
Deployment and Job. Platform components never run on sandbox nodes, whose
taints they do not tolerate.
*/}}
{{- define "boxe.platformPlacement" -}}
{{- with .Values.platform.nodeSelector }}
nodeSelector: {{- toYaml . | nindent 2 }}
{{- end }}
{{- with .Values.platform.tolerations }}
tolerations: {{- toYaml . | nindent 2 }}
{{- end }}
{{- with .Values.platform.affinity }}
affinity: {{- toYaml . | nindent 2 }}
{{- end }}
{{- end -}}

{{/*
boxe.settingsData: the data of ConfigMap boxe-install, from .Values.settings.
*/}}
{{- define "boxe.settingsData" -}}
trustDomain: {{ .Values.settings.trustDomain | quote }}
ingressDomain: {{ .Values.settings.ingressDomain | quote }}
ingressAudience: {{ .Values.settings.ingressAudience | quote }}
sandboxRuntimeClasses: {{ join "," .Values.settings.sandboxRuntimeClasses | quote }}
credentialProviders: {{ .Values.settings.credentialProviders | toJson | quote }}
{{- end -}}

{{/*
boxe.settingsGuard: boxe-install is immutable, so an upgrade that changes it
would fail half-applied. Refuse it before anything is applied, naming the
keys that differ. Needs a cluster (lookup); helm template skips it.
*/}}
{{- define "boxe.settingsGuard" -}}
{{- $have := lookup "v1" "ConfigMap" "boxe-system" "boxe-install" -}}
{{- if $have -}}
{{- $want := include "boxe.settingsData" . | fromYaml -}}
{{- $haveData := $have.data | default dict -}}
{{- $diff := list -}}
{{- range $k := keys $want $haveData | uniq | sortAlpha -}}
{{- if ne (toString (get $want $k)) (toString (get $haveData $k)) -}}
{{- $diff = append $diff $k -}}
{{- end -}}
{{- end -}}
{{- if $diff -}}
{{- fail (printf "the install settings are immutable and these differ from ConfigMap boxe-system/boxe-install: %s. To change them, delete that ConfigMap, upgrade, then restart every boxe component (docs/reference/install-settings.md)" (join ", " $diff)) -}}
{{- end -}}
{{- end -}}
{{- end -}}

{{/*
boxe.ingressOIDC: the extproc flags that turn People on, from
.Values.ingress.oidc. Empty when no issuer is set.
*/}}
{{- define "boxe.ingressOIDCArgs" -}}
{{- with .Values.ingress.oidc -}}
{{- if .issuer -}}
{{- if not .clientID }}{{ fail "ingress.oidc.clientID is required with ingress.oidc.issuer" }}{{ end -}}
{{- if not .clientSecret.name }}{{ fail "ingress.oidc.clientSecret.name is required with ingress.oidc.issuer" }}{{ end -}}
{{- if not .usernameClaim }}{{ fail "ingress.oidc.usernameClaim is required with ingress.oidc.issuer: the API server's username claim" }}{{ end -}}
{{- if kindIs "invalid" .usernamePrefix }}{{ fail "ingress.oidc.usernamePrefix is required with ingress.oidc.issuer: the API server's username prefix, \"\" for none" }}{{ end }}
- {{ printf "--oidc-issuer=%s" .issuer | quote }}
- {{ printf "--oidc-client-id=%s" .clientID | quote }}
- {{ printf "--oidc-client-secret-file=/var/run/boxe-ingress/oidc-client/%s" .clientSecret.key | quote }}
- {{ printf "--oidc-username-claim=%s" .usernameClaim | quote }}
- {{ printf "--oidc-username-prefix=%s" .usernamePrefix | quote }}
{{- with .groupsClaim }}
- {{ printf "--oidc-groups-claim=%s" . | quote }}
{{- end }}
{{- with .ca.configMap }}
- {{ printf "--oidc-ca=/var/run/boxe-ingress/oidc-ca/%s" $.Values.ingress.oidc.ca.key | quote }}
{{- end }}
{{- with .audiences }}
- {{ printf "--oidc-audiences=%s" (join "," .) | quote }}
{{- end }}
{{- with .scopes }}
- {{ printf "--oidc-scopes=%s" (join "," .) | quote }}
{{- end }}
{{- if .emailsVerified }}
- --oidc-emails-verified
{{- end }}
{{- with .sessionTTL }}
- {{ printf "--session-ttl=%s" . | quote }}
{{- end }}
{{- end -}}
{{- end -}}
{{- end -}}


{{/*
The API client timings (values timing.apiReadIdleSeconds and
timing.apiPingTimeoutSeconds) as client-go's environment variables, for the
env of every container that watches the API. Empty: client-go's defaults.
*/}}
{{- define "boxe.apiTimingEnv" -}}
{{- with .Values.timing.apiReadIdleSeconds }}
- {name: HTTP2_READ_IDLE_TIMEOUT_SECONDS, value: {{ . | toString | quote }}}
{{- end }}
{{- with .Values.timing.apiPingTimeoutSeconds }}
- {name: HTTP2_PING_TIMEOUT_SECONDS, value: {{ . | toString | quote }}}
{{- end }}
{{- end -}}

{{/*
The freshness timings as flags, for boxe-node and both gateways'
processors. Empty values keep their defaults.
*/}}
{{- define "boxe.freshnessTimingArgs" -}}
{{- with .Values.timing.staleAfter }}
- {{ printf "-stale-after=%s" . | quote }}
{{- end }}
{{- with .Values.timing.heartbeatInterval }}
- {{ printf "-heartbeat-interval=%s" . | quote }}
{{- end }}
{{- with .Values.timing.heartbeatTimeout }}
- {{ printf "-heartbeat-timeout=%s" . | quote }}
{{- end }}
{{- end -}}

{{/*
boxe-node's fail-closed timings as flags. Empty values keep its defaults.
*/}}
{{- define "boxe.nodeTimingArgs" -}}
{{- include "boxe.freshnessTimingArgs" . }}
{{- with .Values.timing.narrowingWindow }}
- {{ printf "-narrowing-window=%s" . | quote }}
{{- end }}
{{- with .Values.timing.resync }}
- {{ printf "-resync=%s" . | quote }}
{{- end }}
{{- end -}}

{{/*
boxe.envoyFile: one file of a gateway's Envoy configuration, (list . "boxe-egress/envoy.yaml"),
from the chart's envoy/ directory, rendered as a template (the trust domain).
*/}}
{{- define "boxe.envoyFile" -}}
{{- $root := index . 0 -}}
{{- $path := printf "envoy/%s" (index . 1) -}}
{{- $body := $root.Files.Get $path -}}
{{- if not $body }}{{ fail (printf "chart file %s is missing or empty" $path) }}{{ end -}}
{{- tpl $body $root | trimSuffix "\n" -}}
{{- end -}}
