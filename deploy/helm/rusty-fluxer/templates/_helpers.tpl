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

{{- define "rusty-fluxer.probe" -}}
{{- if .Values.localAuth.enabled -}}
exec:
  command: ["/bin/busybox", "wget", "-q", "-O", "/dev/null", "http://127.0.0.1:8088/.well-known/fluxer"]
{{- else -}}
httpGet:
  path: /.well-known/fluxer
  port: http
{{- end -}}
{{- end -}}
