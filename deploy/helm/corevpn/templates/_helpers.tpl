{{/*
Expand the name of the chart.
*/}}
{{- define "corevpn.name" -}}
{{- default .Chart.Name .Values.nameOverride | trunc 63 | trimSuffix "-" }}
{{- end }}

{{/*
Create a default fully qualified app name.
*/}}
{{- define "corevpn.fullname" -}}
{{- if .Values.fullnameOverride }}
{{- .Values.fullnameOverride | trunc 63 | trimSuffix "-" }}
{{- else }}
{{- $name := default .Chart.Name .Values.nameOverride }}
{{- if contains $name .Release.Name }}
{{- .Release.Name | trunc 63 | trimSuffix "-" }}
{{- else }}
{{- printf "%s-%s" .Release.Name $name | trunc 63 | trimSuffix "-" }}
{{- end }}
{{- end }}
{{- end }}

{{/*
Create chart name and version as used by the chart label.
*/}}
{{- define "corevpn.chart" -}}
{{- printf "%s-%s" .Chart.Name .Chart.Version | replace "+" "_" | trunc 63 | trimSuffix "-" }}
{{- end }}

{{/*
Common labels
*/}}
{{- define "corevpn.labels" -}}
helm.sh/chart: {{ include "corevpn.chart" . }}
{{ include "corevpn.selectorLabels" . }}
{{- if .Chart.AppVersion }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
{{- end }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
{{- end }}

{{/*
Selector labels
*/}}
{{- define "corevpn.selectorLabels" -}}
app.kubernetes.io/name: {{ include "corevpn.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end }}

{{/*
Selector labels for server
*/}}
{{- define "corevpn.serverSelectorLabels" -}}
{{ include "corevpn.selectorLabels" . }}
app.kubernetes.io/component: server
{{- end }}

{{/*
Selector labels for web
*/}}
{{- define "corevpn.webSelectorLabels" -}}
{{ include "corevpn.selectorLabels" . }}
app.kubernetes.io/component: web
{{- end }}

{{/*
Create the name of the service account to use
*/}}
{{- define "corevpn.serviceAccountName" -}}
{{- if .Values.serviceAccount.create }}
{{- default (include "corevpn.fullname" .) .Values.serviceAccount.name }}
{{- else }}
{{- default "default" .Values.serviceAccount.name }}
{{- end }}
{{- end }}

{{/*
A PKI value as a Secret's data holds it: base64 as given; the file's own text
(e.g. given with --set-file) encoded: PEM or a ta.key's armor (a "-----BEGIN"
or "-----END" line), a ta.key's "#" comments (a character base64, even
base64url's "-" and "_", never has), or one in bare hex (hex digits and blanks
alone, which base64 of a key never is)
*/}}
{{- define "corevpn.pkiData" -}}
{{- if or (regexMatch "#|-----(BEGIN|END) " .) (regexMatch "^[0-9a-fA-F\\s]+$" .) }}
{{- b64enc . }}
{{- else }}
{{- /* (base64 wrapped over lines, e.g. `base64` without -w0, unwrapped;
     base64url, e.g. `basenc --base64url`, made standard base64 and padded:
     the only kind a Secret's data takes) */}}
{{- $b64 := regexReplaceAll "\\s" . "" | replace "-" "+" | replace "_" "/" }}
{{- $b64 }}{{ repeat (mod (sub 4 (mod (len $b64) 4)) 4 | int) "=" }}
{{- end }}
{{- end }}

{{/*
Refuses an existing Secret whose csrf-key, where the cluster can be read, is
too short for the web UI (which would refuse to start, every pod in a crash
loop), or secrets.csrfKey set beside it, which would not be used
*/}}
{{- define "corevpn.checkExistingSecret" -}}
{{- if .Values.secrets.existingSecret }}
{{- if .Values.secrets.csrfKey }}
{{- fail "secrets.csrfKey is not used with secrets.existingSecret: put it in that Secret, under csrf-key" }}
{{- end }}
{{- $existing := lookup "v1" "Secret" .Release.Namespace .Values.secrets.existingSecret }}
{{- $stored := dig "data" "csrf-key" "" $existing }}
{{- if $stored }}
{{- $storedPassword := dig "data" (include "corevpn.adminPasswordKey" .) "" $existing }}
{{- $problem := include "corevpn.csrfKeyProblem" (dict "key" (b64dec $stored) "password" (b64dec $storedPassword)) }}
{{- if $problem }}
{{- fail (printf "Secret %s's csrf-key %s: the web UI would refuse to start" .Values.secrets.existingSecret $problem) }}
{{- end }}
{{- end }}
{{- end }}
{{- end }}

{{/*
What the web UI would refuse in a CSRF key secret (see csrf::secret_problem),
as text, or nothing: from a dict of "key" and "password" (the admin password,
where the chart knows it)
*/}}
{{- define "corevpn.csrfKeyProblem" -}}
{{- $key := .key }}
{{- $notUtf8 := false }}
{{- /* (bytes not UTF-8: split into UTF-8 sequences, each such byte comes
     alone, at 0x80 or above, as no character does) */}}
{{- range splitList "" $key }}
{{- if and (eq (len .) 1) (ge . "\x80") }}
{{- $notUtf8 = true }}
{{- end }}
{{- end }}
{{- if lt (len $key) 32 }}
{{- print "is shorter than 32 bytes" }}
{{- else if $notUtf8 }}
{{- print "is not valid UTF-8 text" }}
{{- else if not (trim $key) }}
{{- print "is blank" }}
{{- else if and .password (eq $key .password) }}
{{- print "is the admin password" }}
{{- else if lt (len (uniq (splitList "" $key))) 8 }}
{{- print "holds under 8 different characters" }}
{{- end }}
{{- end }}

{{/*
Create the name of the secret for admin credentials
*/}}

{{- define "corevpn.secretName" -}}
{{- if .Values.secrets.existingSecret }}
{{- .Values.secrets.existingSecret }}
{{- else }}
{{- include "corevpn.fullname" . }}-secrets
{{- end }}
{{- end }}

{{/*
Create the name of the PKI secret
*/}}
{{- define "corevpn.pkiSecretName" -}}
{{- if .Values.pki.existingSecret }}
{{- .Values.pki.existingSecret }}
{{- else }}
{{- include "corevpn.fullname" . }}-pki
{{- end }}
{{- end }}

{{/*
Name of the revoked-clients PersistentVolumeClaim
*/}}
{{- define "corevpn.revocationClaimName" -}}
{{- default (printf "%s-revocation" (include "corevpn.fullname" .)) .Values.revocation.persistence.existingClaim }}
{{- end }}

{{/*
This release's own web UI salt (see web_ui_salt): with the public host, the
salt of the CSRF token key where no csrf-key is set (e.g. an existingSecret
without one), so releases sharing a host and password never share a key.
server.webUiSalt, else one made from the release's namespace and name: the same
on every render, never random, so a render without a cluster (helm template,
--dry-run, Argo CD) never changes the config, nor rolls the pods.
*/}}
{{- define "corevpn.webUiSalt" -}}
{{- .Values.server.webUiSalt | default (printf "corevpn-web-ui\x00%s\x00%s" .Release.Namespace .Release.Name | sha256sum | trunc 32) }}
{{- end }}

{{/*
Generate config.toml content
*/}}
{{- define "corevpn.configToml" -}}
[server]
listen_addr = "0.0.0.0:{{ .Values.server.port }}"
{{- if .Values.server.tcpEnabled }}
tcp_listen_addr = "0.0.0.0:{{ .Values.server.tcpPort }}"
{{- end }}
public_host = {{ .Values.server.publicHost | quote }}
web_ui_salt = {{ include "corevpn.webUiSalt" . | quote }}
protocol = "udp"
max_clients = {{ .Values.server.maxClients }}
data_dir = "/var/lib/corevpn"

[network]
subnet = {{ .Values.server.subnet | quote }}
dns = {{ .Values.server.dns | toJson }}
redirect_gateway = {{ .Values.server.redirectGateway }}
mtu = {{ .Values.server.mtu }}

[security]
cipher = {{ .Values.security.cipher | quote }}
tls_min_version = {{ .Values.security.tlsMinVersion | quote }}
tls_auth = {{ .Values.security.tlsAuth }}
tls_crypt = {{ .Values.security.tlsCrypt }}
cert_lifetime_days = {{ .Values.security.certLifetimeDays }}
client_cert_lifetime_days = {{ .Values.security.clientCertLifetimeDays }}
reneg_sec = {{ .Values.security.renegSec }}
pfs = true
{{- if .Values.revocation.persistence.enabled }}
revocation_list = "/var/lib/corevpn-revocation/revoked-clients.json"
{{- end }}

[logging]
level = {{ .Values.logging.level | quote }}
format = {{ .Values.logging.format | quote }}
connection_mode = {{ .Values.logging.connectionMode | quote }}

[logging.connection_events]
attempts = {{ .Values.logging.events.attempts }}
connects = {{ .Values.logging.events.connects }}
disconnects = {{ .Values.logging.events.disconnects }}
auth_events = {{ .Values.logging.events.authEvents }}
transfer_stats = {{ .Values.logging.events.transferStats }}
ip_changes = {{ .Values.logging.events.ipChanges }}
renegotiations = {{ .Values.logging.events.renegotiations }}

[logging.anonymization]
hash_client_ips = {{ .Values.logging.anonymization.hashClientIps }}
truncate_client_ips = {{ .Values.logging.anonymization.truncateClientIps }}
hash_usernames = {{ .Values.logging.anonymization.hashUsernames }}
round_timestamps = {{ .Values.logging.anonymization.roundTimestamps }}
aggregate_transfer_stats = {{ .Values.logging.anonymization.aggregateTransferStats }}

[logging.retention]
days = {{ .Values.logging.retention.days }}
auto_purge = {{ .Values.logging.retention.autoPurge }}
{{- if .Values.oauth.enabled }}

[oauth]
enabled = true
provider = {{ .Values.oauth.provider | quote }}
client_id = {{ .Values.oauth.clientId | quote }}
{{- if .Values.oauth.issuerUrl }}
issuer_url = {{ .Values.oauth.issuerUrl | quote }}
{{- end }}
{{- if .Values.oauth.tenantId }}
tenant_id = {{ .Values.oauth.tenantId | quote }}
{{- end }}
{{- if .Values.oauth.domain }}
domain = {{ .Values.oauth.domain | quote }}
{{- end }}
{{- if .Values.oauth.allowedDomains }}
allowed_domains = {{ .Values.oauth.allowedDomains | toJson }}
{{- end }}
{{- if .Values.oauth.requiredGroups }}
required_groups = {{ .Values.oauth.requiredGroups | toJson }}
{{- end }}
{{- end }}
{{- end }}

{{/*
The admin password the chart's Secret holds: secrets.adminPassword, else the
one the Secret already holds (helm upgrade), else a new random one. Made once
per render (kept in .Values, which every template shares), so the Secret and
the web pod's checksum of it always agree.
*/}}
{{- define "corevpn.adminPassword" -}}
{{- if not (hasKey .Values "_corevpnAdminPassword") }}
{{- $password := .Values.secrets.adminPassword }}
{{- if not $password }}
{{- $name := printf "%s-secrets" (include "corevpn.fullname" .) }}
{{- $stored := dig "data" "admin-password" "" (lookup "v1" "Secret" .Release.Namespace $name) }}
{{- if $stored }}
{{- $password = b64dec $stored }}
{{- else }}
{{- $password = randAlphaNum 32 }}
{{- end }}
{{- end }}
{{- $_ := set .Values "_corevpnAdminPassword" $password }}
{{- end }}
{{- index .Values "_corevpnAdminPassword" }}
{{- end }}

{{/*
The random secret the web UI replicas derive their CSRF token key from (see
COREVPN_WEB_CSRF_KEY): secrets.csrfKey, else the one the chart's Secret
already holds (helm upgrade), else a new random one; made once per render,
as the password
*/}}
{{- define "corevpn.csrfKey" -}}
{{- if not (hasKey .Values "_corevpnCsrfKey") }}
{{- $key := .Values.secrets.csrfKey | default "" | toString }}
{{- $password := include "corevpn.adminPassword" . }}
{{- if $key }}
{{- $problem := include "corevpn.csrfKeyProblem" (dict "key" $key "password" $password) }}
{{- if $problem }}
{{- fail (printf "secrets.csrfKey %s (set a random one, e.g. from `openssl rand -base64 32`)" $problem) }}
{{- end }}
{{- else }}
{{- $name := printf "%s-secrets" (include "corevpn.fullname" .) }}
{{- $stored := dig "data" "csrf-key" "" (lookup "v1" "Secret" .Release.Namespace $name) }}
{{- $key = ternary (b64dec $stored) (randAlphaNum 48) (ne $stored "") }}
{{- $problem := include "corevpn.csrfKeyProblem" (dict "key" $key "password" $password) }}
{{- if $problem }}
{{- fail (printf "Secret %s's csrf-key %s: the web UI would refuse to start (remove it, and a new one is made, or set secrets.csrfKey)" $name $problem) }}
{{- end }}
{{- end }}
{{- $_ := set .Values "_corevpnCsrfKey" $key }}
{{- end }}
{{- index .Values "_corevpnCsrfKey" }}
{{- end }}

{{/*
The admin password's key in its Secret: secrets.existingSecretKey in an
existing one, else the key the chart's own Secret writes
*/}}
{{- define "corevpn.adminPasswordKey" -}}
{{- if .Values.secrets.existingSecret }}
{{- .Values.secrets.existingSecretKey | default "admin-password" }}
{{- else }}
{{- "admin-password" }}
{{- end }}
{{- end }}
