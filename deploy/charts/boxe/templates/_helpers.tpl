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
The freshness timings as flags, for boxe-node and boxe-egress's processor.
Empty values keep their defaults.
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
