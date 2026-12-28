#!/usr/bin/env bash
# Watchpost agent installer for Debian and Ubuntu. Safe to run again, for example to change the logs.
#
#   sudo ./install.sh -auth -web -firewall -kernel
#
#   -auth        logins, SSH, sudo (/var/log/auth.log)
#   -web         access logs of nginx, Apache, Traefik and lighttpd
#   -firewall    UFW and iptables
#   -kernel      kernel messages; includes the firewall lines, which are then sent only once
#   -file SPEC   any other log, as PATH:FORMAT[:SOURCE]; can be repeated
#   -from-start  also send what is already in the logs (default: only new lines)
#
# Asks for the API key (Admin > API tokens). It installs shipper.py as the service watchpost-shipper,
# which sends to the server below over TLS and trusts only the CA in ca.pem.
# deploy/agent-install.sh is the template; the Admin page fills in the three values.
set -euo pipefail

SERVER_NAME="@@SERVER_NAME@@"
SERVER_PORT="@@SERVER_PORT@@"
SERVER_IP="@@SERVER_IP@@"

SRC="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SERVICE_USER=watchpost-shipper
BIN=/usr/local/bin/watchpost-shipper
CONF=/etc/watchpost-shipper
STATE=/var/lib/watchpost-shipper
UNIT=/etc/systemd/system/watchpost-shipper.service
LOGS=/var/log
NGINX=/etc/nginx
APACHE=/etc/apache2

AUTH=0 WEB=0 FIREWALL=0 KERNEL=0 FROM_START=""
EXTRA=()
FILES=()

log() { printf '==> %s\n' "$*"; }
warn() { printf 'warning: %s\n' "$*" >&2; }
die() { printf 'error: %s\n' "$*" >&2; exit 1; }
usage() { sed -n '2,11p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'; }

while [ $# -gt 0 ]; do
    case "$1" in
        -auth|--auth) AUTH=1 ;;
        -web|--web) WEB=1 ;;
        -firewall|--firewall) FIREWALL=1 ;;
        -kernel|--kernel) KERNEL=1 ;;
        -from-start|--from-start) FROM_START=" --from-start" ;;
        -file|--file) [ $# -ge 2 ] || die "$1 needs PATH:FORMAT[:SOURCE]"; EXTRA+=("$2"); shift ;;
        -h|-help|--help) usage; exit 0 ;;
        *) usage >&2; die "unknown option: $1" ;;
    esac
    shift
done
if [ $((AUTH + WEB + FIREWALL + KERNEL + ${#EXTRA[@]})) -eq 0 ]; then
    usage >&2
    die "choose at least one log type"
fi

[ "$(id -u)" -eq 0 ] || die "run it with sudo"
command -v systemctl >/dev/null || die "this installer needs systemd"
command -v python3 >/dev/null || die "python3 is missing: apt-get install -y python3"
python3 -c 'import sys; sys.exit(sys.version_info < (3, 10))' || die "Python 3.10 or newer is required"

# --- The certificate authority -----------------------------------------------------------
[ -f "$SRC/shipper.py" ] || die "shipper.py is not next to install.sh; extract the whole bundle"
[ -f "$SRC/ca.pem" ] || die "ca.pem is not next to install.sh; extract the whole bundle"
python3 -c 'import ssl, sys; ssl.create_default_context(cafile=sys.argv[1])' "$SRC/ca.pem" 2>/dev/null ||
    die "ca.pem is not a valid certificate; download the bundle again"
log "certificate authority found"

# --- Which logs --------------------------------------------------------------------------
HOST="$(hostname -s | tr -c 'A-Za-z0-9_\n-' '-' | cut -c1-40)"

add() {  # PATH FORMAT SOURCE
    [[ "$1" =~ ^/[A-Za-z0-9_./-]+$ ]] || { warn "skipping $1: unsupported characters in its name"; return; }
    FILES+=("$1:$2:$3")
}

if [ $((AUTH + FIREWALL + KERNEL)) -gt 0 ] && ! command -v rsyslogd >/dev/null; then
    # Debian 12 and minimal images log to the journal only, so these files would never appear.
    [ -t 0 ] || die "rsyslog is missing, so auth.log and kern.log do not exist: apt-get install -y rsyslog"
    read -rp "rsyslog is needed to write auth.log and kern.log. Install it now? [Y/n] " answer
    [[ "${answer:-y}" =~ ^[Yy] ]] || die "cannot collect these logs without rsyslog"
    apt-get update -q && DEBIAN_FRONTEND=noninteractive apt-get install -y -q rsyslog
fi

[ "$AUTH" -eq 0 ] || add "$LOGS/auth.log" authlog "$HOST-auth"
[ "$KERNEL" -eq 0 ] || add "$LOGS/kern.log" authlog "$HOST-kernel"
if [ "$FIREWALL" -eq 1 ]; then
    # rsyslog writes firewall lines to kern.log, and UFW's also to ufw.log unless "& stop" is turned on.
    ufw_only=0
    if grep -qsE '^[[:space:]]*&[[:space:]]*(stop|~)' /etc/rsyslog.d/20-ufw.conf; then ufw_only=1; fi
    if [ -f "$LOGS/ufw.log" ] && { [ "$KERNEL" -eq 0 ] || [ "$ufw_only" -eq 1 ]; }; then
        add "$LOGS/ufw.log" authlog "$HOST-firewall"
    elif [ "$KERNEL" -eq 1 ]; then
        log "firewall lines are already in kern.log; sending them once, as $HOST-kernel"
    else
        log "no ufw.log; reading firewall lines from kern.log (kernel messages come along)"
        add "$LOGS/kern.log" authlog "$HOST-firewall"
    fi
fi
web_logs() {  # Prints NAME PATH: usual file names, plus the logs named in the nginx and Apache configuration.
    local entry path
    shopt -s nullglob
    for entry in nginx apache2:apache httpd:apache traefik lighttpd; do
        for path in "$LOGS/${entry%%:*}/"*access*.log "$LOGS/${entry%%:*}/"*access_log; do
            printf '%s %s\n' "${entry##*:}" "$path"
        done
    done
    shopt -u nullglob
    { grep -RhsE '^[[:space:]]*access_log[[:space:]]+/' "$NGINX/nginx.conf" "$NGINX/conf.d" "$NGINX/sites-enabled" || true; } |
        awk '{ sub(/;.*/, "", $2); print "nginx", $2 }'
    { grep -RhsE '^[[:space:]]*CustomLog[[:space:]]' "$APACHE/apache2.conf" "$APACHE/conf-enabled" "$APACHE/sites-enabled" || true; } |
        awk -v dir="$LOGS/apache2" '{ gsub(/"/, "", $2); sub(/^\$[{]APACHE_LOG_DIR[}]/, dir, $2); if ($2 ~ /^\//) print "apache", $2 }'
}
if [ "$WEB" -eq 1 ]; then
    before=${#FILES[@]}
    while read -r name path; do
        [[ "$path" != /dev/* ]] || continue
        last="$(tail -n 1 "$path" 2>/dev/null || true)"
        # What the server's parser needs: [time] "request" status
        if [ -n "$last" ] && ! [[ "$last" =~ \[[^]]+\]\ \"[^\"]*\"\ [0-9]{3}\  ]]; then
            warn "skipping $path: not in the common/combined access log format that Watchpost reads"
            continue
        fi
        stem="$(basename "$path" .log | tr -c 'A-Za-z0-9_\n-' '-')"
        if [[ "$stem" == access || "$stem" == access_log ]]; then source="$HOST-$name"; else source="$HOST-$name-$stem"; fi
        add "$path" weblog "${source:0:64}"
    done < <(web_logs | awk '!seen[$2]++')
    [ "${#FILES[@]}" -gt "$before" ] ||
        warn "no web access logs found in $LOGS or in the nginx and Apache configuration; use -file PATH:weblog"
fi
for spec in ${EXTRA[@]+"${EXTRA[@]}"}; do
    [[ "$spec" =~ ^/[A-Za-z0-9_./-]+:[a-z]+(:[A-Za-z0-9_.-]+)?$ ]] || die "-file must look like /path/to.log:FORMAT or /path/to.log:FORMAT:SOURCE"
    FILES+=("$spec")
done
[ ${#FILES[@]} -gt 0 ] || die "nothing to send"

# --- The server --------------------------------------------------------------------------
if ! getent hosts "$SERVER_NAME" >/dev/null; then
    [ -n "$SERVER_IP" ] ||
        die "$SERVER_NAME does not resolve. Add it to your DNS, or set the server IP on the Admin page and download again"
    log "adding $SERVER_NAME to /etc/hosts"
    printf '%s %s\n' "$SERVER_IP" "$SERVER_NAME" >> /etc/hosts
elif [ -n "$SERVER_IP" ] && ! getent ahosts "$SERVER_NAME" | grep -qF "$SERVER_IP "; then
    warn "$SERVER_NAME resolves to $(getent hosts "$SERVER_NAME" | awk '{print $1; exit}'), not to $SERVER_IP; check /etc/hosts"
fi

ask_server() {  # Empty upload. With no key: proves TLS works. With a key on stdin: 401/403 means it is not accepted.
    python3 -c '
import http.client, ssl, sys
name, port, cafile = sys.argv[1:]
key = sys.stdin.readline().strip()
connection = http.client.HTTPSConnection(name, int(port), timeout=10, context=ssl.create_default_context(cafile=cafile))
try:
    connection.request("POST", "/api/ingest/upload", b"", {"Authorization": "Bearer " + key, "Content-Type": "text/plain"})
    status = connection.getresponse().status
except (OSError, http.client.HTTPException) as exc:
    sys.exit(f"cannot reach {name}:{port} over TLS: {exc}")
if status >= 500:
    sys.exit(f"the server answered HTTP {status}: is Watchpost running?")
sys.exit(3 if key and status in (401, 403) else 0)
' "$SERVER_NAME" "$SERVER_PORT" "$SRC/ca.pem"
}

ask_server </dev/null || die "the agent was not installed; fix the connection and run this again"
log "TLS connection to $SERVER_NAME:$SERVER_PORT works, and the server's certificate is from our CA"

# --- The API key -------------------------------------------------------------------------
KEY=""
for attempt in 1 2 3; do
    if [ -t 0 ]; then
        hint=""
        [ ! -s "$CONF/token" ] || hint=", or Enter to keep the saved one"
        read -rsp "API key (not shown$hint): " KEY; echo
    else
        read -r KEY || true   # sudo ./install.sh -auth < keyfile
    fi
    KEY="${KEY//[[:space:]]/}"
    if [ -z "$KEY" ] && [ -s "$CONF/token" ]; then KEY="$(cat "$CONF/token")"; fi
    if [[ "$KEY" == wp_* ]]; then
        rc=0; ask_server <<<"$KEY" || rc=$?
        [ "$rc" -ne 0 ] || break
        [ "$rc" -eq 3 ] || die "could not check the API key"
        warn "the server does not accept this API key"
    else
        warn "an API key starts with wp_"
    fi
    KEY=""
    [ -t 0 ] || break
done
[ -n "$KEY" ] || die "no valid API key; create one with the ingest capability under Admin > API tokens"
log "API key accepted"

# --- Install -----------------------------------------------------------------------------
id -u "$SERVICE_USER" >/dev/null 2>&1 ||
    useradd --system --no-create-home --shell /usr/sbin/nologin --groups adm "$SERVICE_USER"   # adm can read /var/log
install -m 0755 "$SRC/shipper.py" "$BIN"
install -d -m 0750 -o "$SERVICE_USER" "$CONF" "$STATE"
install -m 0644 "$SRC/ca.pem" "$CONF/ca.pem"
printf '%s\n' "$KEY" | install -m 0600 -o "$SERVICE_USER" /dev/stdin "$CONF/token"
unset KEY

args=""
for spec in "${FILES[@]}"; do
    path="${spec%%:*}"
    if [ ! -e "$path" ]; then
        warn "$path does not exist yet; it is sent as soon as it appears"
    elif ! runuser -u "$SERVICE_USER" -- test -r "$path"; then
        warn "skipping $path: the user $SERVICE_USER cannot read it"
        continue
    fi
    args+=" --file $spec"
    log "sending $path"
done
[ -n "$args" ] || die "none of the logs can be read"

cat > "$UNIT" <<EOF
[Unit]
Description=Watchpost log shipper
After=network-online.target
Wants=network-online.target

[Service]
User=$SERVICE_USER
ExecStart=/usr/bin/python3 $BIN --url https://$SERVER_NAME:$SERVER_PORT --cafile $CONF/ca.pem --token-file $CONF/token --state $STATE/positions.json$FROM_START$args
Restart=always
RestartSec=5
NoNewPrivileges=yes
ProtectSystem=strict
ReadWritePaths=$STATE
ProtectHome=yes
PrivateTmp=yes

[Install]
WantedBy=multi-user.target
EOF
systemctl daemon-reload
systemctl enable watchpost-shipper
systemctl restart watchpost-shipper
sleep 3
systemctl is-active --quiet watchpost-shipper || die "the service stopped; see: journalctl -u watchpost-shipper -n 30"

if [ -e /etc/rsyslog.d/60-watchpost.conf ]; then
    warn "rsyslog still forwards to Watchpost as well. To avoid sending logs twice:"
    warn "  sudo rm /etc/rsyslog.d/60-watchpost.conf && sudo systemctl restart rsyslog"
fi
log "done: the agent is running and starts at boot"
log "watch it with: sudo journalctl -u watchpost-shipper -f"
