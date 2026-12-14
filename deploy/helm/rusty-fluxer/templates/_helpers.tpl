{{- define "rusty-fluxer.fullname" -}}
{{- if eq .Release.Name .Chart.Name -}}
{{- .Release.Name -}}
{{- else -}}
{{- printf "%s-%s" .Release.Name .Chart.Name | trunc 63 | trimSuffix "-" -}}
{{- end -}}
{{- end -}}

{{- define "rusty-fluxer.selectorLabels" -}}
app.kubernetes.io/name: {{ .Chart.Name }}
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end -}}

{{- define "rusty-fluxer.labels" -}}
{{ include "rusty-fluxer.selectorLabels" . }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
helm.sh/chart: {{ printf "%s-%s" .Chart.Name .Chart.Version | replace "+" "_" }}
{{- end -}}

{{- define "rusty-fluxer.image" -}}
{{- $repository := required "image.repository is required" .Values.image.repository -}}
{{- if .Values.image.digest -}}
  {{- if not (regexMatch "^sha256:[a-f0-9]{64}$" .Values.image.digest) -}}
    {{- fail "image.digest must be sha256 followed by 64 lowercase hexadecimal characters" -}}
  {{- end -}}
  {{- printf "%s@%s" $repository .Values.image.digest -}}
{{- else -}}
  {{- printf "%s:%s" $repository (default .Chart.AppVersion .Values.image.tag) -}}
{{- end -}}
{{- end -}}

{{- define "rusty-fluxer.dnsName" -}}
{{- if or (gt (len .) 253) (not (regexMatch "^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*$" .)) -}}
{{- fail "use a lowercase DNS name with valid labels" -}}
{{- end -}}
{{- end -}}

{{- define "rusty-fluxer.ingress.validate" -}}
{{- $ingress := .Values.ingress -}}
{{- $dns := $ingress.dns01 -}}
{{- if and .Values.localAuth.enabled (or $ingress.enabled $ingress.tlsSecret $dns.enabled) -}}
{{- fail "localAuth cannot expose ingress or TLS" -}}
{{- end -}}
{{- if and .Values.postgres.enabled (or $ingress.enabled $ingress.tlsSecret $dns.enabled) -}}
{{- fail "postgres cannot expose ingress or TLS" -}}
{{- end -}}
{{- if and (not $ingress.enabled) (or $ingress.tlsSecret $dns.enabled) -}}
{{- fail "ingress must be enabled before configuring TLS" -}}
{{- end -}}
{{- if $ingress.enabled -}}
{{- $host := required "ingress.host is required when ingress is enabled" $ingress.host -}}
{{- include "rusty-fluxer.dnsName" $host -}}
{{- if regexMatch "^([0-9]+\\.){3}[0-9]+$" $host -}}
{{- fail "ingress.host must be a DNS name" -}}
{{- end -}}
{{- with $ingress.tlsSecret -}}
{{- include "rusty-fluxer.dnsName" . -}}
{{- end -}}
{{- if $dns.enabled -}}
{{- if $ingress.tlsSecret -}}
{{- fail "choose either the static TLS Secret or DNS-01 TLS" -}}
{{- end -}}
{{- if not (regexMatch "\\.[a-z][a-z0-9-]*$" $host) -}}
{{- fail "DNS-01 requires an explicit fully qualified DNS hostname" -}}
{{- end -}}
{{- include "rusty-fluxer.dnsName" (required "ingress.dns01.secretName is required" $dns.secretName) -}}
{{- include "rusty-fluxer.dnsName" (required "ingress.dns01.issuerRef.name is required" $dns.issuerRef.name) -}}
{{- if not (has $dns.issuerRef.kind (list "Issuer" "ClusterIssuer")) -}}
{{- fail "ingress.dns01.issuerRef.kind must be Issuer or ClusterIssuer" -}}
{{- end -}}
{{- end -}}
{{- end -}}
{{- end -}}

{{- define "rusty-fluxer.postgres.validate" -}}
{{- $postgres := .Values.postgres -}}
{{- $migration := $postgres.migrationJob -}}
{{- if and (not $postgres.enabled) (or $postgres.operatorEnabled $migration.enabled) -}}
{{- fail "postgres.enabled is required for the operator console or migration Job" -}}
{{- end -}}
{{- if $postgres.enabled -}}
{{- if .Values.localAuth.enabled -}}
{{- fail "postgres and localAuth select different storage backends and cannot both be enabled" -}}
{{- end -}}
{{- if ne (int .Values.replicaCount) 1 -}}
{{- fail "postgres requires replicaCount=1 for its exclusive application lease" -}}
{{- end -}}
{{- include "rusty-fluxer.dnsName" (required "postgres.caSecret is required when postgres is enabled" $postgres.caSecret) -}}
{{- if and $migration.connectionSecret (eq $migration.connectionSecret $postgres.runtimeSecret) -}}
{{- fail "postgres runtime and migration credentials require separate Secrets" -}}
{{- end -}}
{{- if $migration.enabled -}}
{{- include "rusty-fluxer.dnsName" (required "postgres.migrationJob.connectionSecret is required for migration" $migration.connectionSecret) -}}
{{- else -}}
{{- include "rusty-fluxer.dnsName" (required "postgres.runtimeSecret is required for the app" $postgres.runtimeSecret) -}}
{{- if not (or .Values.discovery.existingConfigMap .Values.discovery.existingSecret) -}}
{{- fail "postgres requires discovery.existingConfigMap or discovery.existingSecret" -}}
{{- end -}}
{{- if $postgres.operatorEnabled -}}
{{- $origin := required "postgres.operatorOrigin is required for the operator console" $postgres.operatorOrigin -}}
{{- if or (not (regexMatch "^http://127[.]0[.]0[.]1:[1-9][0-9]{0,4}$" $origin)) (gt (int (regexFind "[0-9]+$" $origin)) 65535) -}}
{{- fail "postgres.operatorOrigin must be an HTTP origin on 127.0.0.1 with an explicit valid port" -}}
{{- end -}}
{{- end -}}
{{- end -}}
{{- end -}}
{{- end -}}

{{- define "rusty-fluxer.postgres.env" -}}
- name: FLUXER_POSTGRES_CONFIG_FILE
  value: /etc/rusty-fluxer-postgres/connection.conf
- name: FLUXER_POSTGRES_CA_FILE
  value: /etc/rusty-fluxer-postgres/ca.crt
{{- end -}}

{{- define "rusty-fluxer.postgres.volume" -}}
- name: postgres
  projected:
    defaultMode: 288
    sources:
      - secret:
          name: {{ .connectionSecret | quote }}
          items:
            - key: {{ .connectionKey | quote }}
              path: connection.conf
      - secret:
          name: {{ .caSecret | quote }}
          items:
            - key: {{ .caKey | quote }}
              path: ca.crt
{{- end -}}

{{- define "rusty-fluxer.probe" -}}
{{- if or .Values.localAuth.enabled .Values.postgres.enabled -}}
exec:
  command: ["/bin/busybox", "wget", "-q", "-O", "/dev/null", "http://127.0.0.1:8088/.well-known/fluxer"]
{{- else -}}
httpGet:
  path: /.well-known/fluxer
  port: http
{{- end -}}
{{- end -}}

{{- define "rusty-fluxer.readinessProbe" -}}
{{- if .Values.postgres.enabled -}}
exec:
  command: ["/bin/busybox", "wget", "-q", "-O", "/dev/null", "http://127.0.0.1:8088/_health/storage"]
{{- else -}}
{{- include "rusty-fluxer.probe" . -}}
{{- end -}}
{{- end -}}
