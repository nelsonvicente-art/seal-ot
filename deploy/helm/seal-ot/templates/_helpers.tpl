{{- define "sealot.labels" -}}
app.kubernetes.io/part-of: seal-ot
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end -}}

{{- define "sealot.image" -}}
image: "{{ .Values.image.repository }}:{{ .Values.image.tag }}"
imagePullPolicy: {{ .Values.image.pullPolicy }}
{{- end -}}

{{- define "sealot.security" -}}
securityContext:
  runAsNonRoot: true
  runAsUser: 10001
  allowPrivilegeEscalation: false
  readOnlyRootFilesystem: true
  capabilities: {drop: ["ALL"]}
{{- end -}}

{{/* A long-running layer: Deployment + Service.
     Args: root, name, port, protocol, args, probe (http path, "tcp" or "snmp"),
     data (mounts the shared volume), keys (creates the run's keys first; only one layer does) */}}
{{- define "sealot.layer" -}}
{{- $r := .root -}}
apiVersion: apps/v1
kind: Deployment
metadata:
  name: {{ .name }}
  labels: {{- include "sealot.labels" $r | nindent 4 }}
    app.kubernetes.io/name: {{ .name }}
spec:
  replicas: 1
  selector:
    matchLabels: {app.kubernetes.io/name: {{ .name }}, app.kubernetes.io/instance: {{ $r.Release.Name }}}
  template:
    metadata:
      labels: {{- include "sealot.labels" $r | nindent 8 }}
        app.kubernetes.io/name: {{ .name }}
    spec:
      {{- if .data }}
      securityContext: {fsGroup: 10001}
      {{- end }}
      {{- if .keys }}
      initContainers:
        - name: keys
          {{- include "sealot.image" $r | nindent 10 }}
          {{- include "sealot.security" $r | nindent 10 }}
          command: ["python", "-m", "seal_ot.keys", "--dir", "/data"]
          volumeMounts: [{name: data, mountPath: /data}]
      {{- end }}
      containers:
        - name: {{ .name }}
          {{- include "sealot.image" $r | nindent 10 }}
          {{- include "sealot.security" $r | nindent 10 }}
          args: {{ toJson .args }}
          ports: [{containerPort: {{ .port }}, protocol: {{ .protocol }}}]
          readinessProbe:
            {{- if eq .probe "tcp" }}
            tcpSocket: {port: {{ .port }}}
            {{- else if eq .probe "snmp" }}
            exec: {command: ["python", "-c", "from seal_ot.collector.readers import snmp; snmp.read('127.0.0.1', {{ .port }})"]}
            {{- else }}
            httpGet: {path: {{ .probe }}, port: {{ .port }}}
            {{- end }}
            periodSeconds: 2
          {{- if .data }}
          volumeMounts: [{name: data, mountPath: /data}]
          {{- end }}
      {{- if .data }}
      volumes: [{name: data, persistentVolumeClaim: {claimName: {{ $r.Release.Name }}-data}}]
      {{- end }}
---
apiVersion: v1
kind: Service
metadata:
  name: {{ .name }}
  labels: {{- include "sealot.labels" $r | nindent 4 }}
spec:
  selector: {app.kubernetes.io/name: {{ .name }}, app.kubernetes.io/instance: {{ $r.Release.Name }}}
  ports: [{port: {{ .port }}, targetPort: {{ .port }}, protocol: {{ .protocol }}}]
{{- end -}}
