{{- define "oidcgate.name" -}}
{{- default .Chart.Name .Values.nameOverride | trunc 63 | trimSuffix "-" }}
{{- end }}
{{- define "oidcgate.fullname" -}}
{{- if .Values.fullnameOverride }}{{ .Values.fullnameOverride | trunc 63 | trimSuffix "-" }}{{ else }}{{ printf "%s-%s" .Release.Name (include "oidcgate.name" .) | trunc 63 | trimSuffix "-" }}{{ end }}
{{- end }}
{{- define "oidcgate.labels" -}}
helm.sh/chart: {{ printf "%s-%s" .Chart.Name .Chart.Version | replace "+" "_" }}
app.kubernetes.io/name: {{ include "oidcgate.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
{{- end }}
{{- define "oidcgate.selectorLabels" -}}
app.kubernetes.io/name: {{ include "oidcgate.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end }}
{{- define "oidcgate.image" -}}
{{- if .digest }}{{ printf "%s@%s" .repository .digest }}{{ else }}{{ printf "%s:%s" .repository (.tag | default $.Chart.AppVersion) }}{{ end }}
{{- end }}
{{- define "oidcgate.secretName" -}}{{ .Values.secret.existingSecret | default (include "oidcgate.fullname" .) }}{{- end }}
