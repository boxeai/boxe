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
boxe.image: the single boxe server image, <registry>/boxe:<tag>.
*/}}
{{- define "boxe.image" -}}
{{- printf "%s/boxe:%s" .Values.image.registry (include "boxe.imageTag" .) -}}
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
boxe.settingsChecksum: a pod-template annotation carrying the hash of the
settings a restart picks up, for the components that read
sandboxRuntimeClasses or credentialProviders: an upgrade that changes
either rolls them.
*/}}
{{- define "boxe.settingsChecksum" -}}
boxe.ai/settings-checksum: {{ include "boxe.settingsData" . | sha256sum | quote }}
{{- end -}}

{{/*
boxe.envoyConfigChecksum: a pod-template annotation carrying the hash of all
rendered files in ConfigMap boxe-egress-envoy so helm upgrade rolls boxe-egress
automatically when Envoy configuration changes.
*/}}
{{- define "boxe.envoyConfigChecksum" -}}
{{- $files := list "boxe-egress/envoy.yaml" "boxe-egress/component-certificate.yaml" "boxe-egress/component-bundle.yaml" "boxe-egress/upstream-bundle.yaml" -}}
{{- $parts := list -}}
{{- range $f := $files -}}
{{- $parts = append $parts (printf "%s=%s" $f (include "boxe.envoyFile" (list $ $f))) -}}
{{- end -}}
boxe.ai/envoy-config-checksum: {{ join "\n---\n" $parts | sha256sum | quote }}
{{- end -}}

{{/*
boxe.settingsGuard: the trust domain is fixed at install, and admission
(boxe-install-settings) refuses an update that changes it, which would
leave the upgrade half-applied. Refuse it before anything is applied.
Needs a cluster (lookup); helm template skips it.
*/}}
{{- define "boxe.settingsGuard" -}}
{{- $have := lookup "v1" "ConfigMap" "boxe-system" "boxe-install" -}}
{{- if $have -}}
{{- $was := get ($have.data | default dict) "trustDomain" | toString -}}
{{- if and $was (ne $was (toString .Values.settings.trustDomain)) -}}
{{- fail (printf "settings.trustDomain is fixed at install: ConfigMap boxe-system/boxe-install has %q, this upgrade %q. Every identity and CA carries the trust domain; reinstall boxe to change it (docs/reference/install-settings.md)" $was (toString .Values.settings.trustDomain)) -}}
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
The freshness timings as flags, for boxe-egress's processor.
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

{{/*
boxe.awsEnabled reports whether aws.boxe.ai is enabled in settings.credentialProviders.
*/}}
{{- define "boxe.awsEnabled" -}}
{{- $cps := .Values.settings.credentialProviders -}}
{{- $list := ternary (list $cps) $cps (kindIs "map" $cps) -}}
{{- range $list -}}
{{- if and (eq (.name | default "") "aws.boxe.ai") (or (not (hasKey . "enabled")) .enabled) -}}
true
{{- end -}}
{{- end -}}
{{- end -}}

{{/*
boxe.identityEnabled reports whether boxe-identity should be deployed (explicitly
via addons.identity.enabled, or automatically when aws.boxe.ai is enabled).
*/}}
{{- define "boxe.identityEnabled" -}}
{{- if or ((.Values.addons).identity).enabled (include "boxe.awsEnabled" .) -}}
true
{{- end -}}
{{- end -}}
