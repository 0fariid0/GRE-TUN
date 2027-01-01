#!/bin/bash
# When Bash reads a process substitution, save the remaining script once.
# Leave stdin connected to the operator. Local scripts run directly.
if [[ ${BASH_SOURCE[0]} == "$0" && ( $0 == /dev/fd/* || $0 == /proc/*/fd/* ) && -p $0 ]]; then
  stream_dir="$(mktemp -d /tmp/gretun-stream.XXXXXXXX)" || exit 1
  trap 'rm -rf -- "$stream_dir"' EXIT
  trap 'exit 129' HUP
  trap 'exit 143' TERM
  stream_file="$stream_dir/GRETUN.sh"
  if ! cat < "$0" > "$stream_file" ||
     [[ $(head -n 1 "$stream_file") != '#!/bin/bash' ]] ||
     [[ $(tail -n 1 "$stream_file") != '# END GRE-TUN MANAGER' ]] ||
     ! /bin/bash -n "$stream_file"; then
    echo "Incomplete script download. Please retry." >&2
    exit 1
  fi
  /bin/bash "$stream_file" "$@"
  exit $?
fi
#!/bin/bash
set -euo pipefail
# GRE-TUN 12.9.0 | English UI | local and streamed launch
APP_VERSION="12.9.0"
GRE_CONFIG_DIR="/etc/gre-tunnels"
GRE_LEGACY_CONF_FILE="/etc/gre-tunnel.conf"
INSTALL_BIN="/usr/local/bin/gretun-manager.sh"
GRE_SERVICE_TEMPLATE="/etc/systemd/system/gre-tunnel@.service"
GRE_LEGACY_SERVICE_UNIT="/etc/systemd/system/gre-tunnel.service"
GRE_SUPERVISOR_INTERVAL=10
GRE_SUPERVISOR_FAIL_LIMIT=3
# Probe failures are useful for diagnostics, but ICMP loss alone must not tear down a live tunnel.
AUTO_REPAIR_ON_PROBE_FAILURE=0
# Real service/interface failures are still repaired automatically.
AUTO_REPAIR_MISSING_INTERFACE=1
HEALTH_SERVICE_UNIT="/etc/systemd/system/gretun-health.service"
HEALTH_TIMER_UNIT="/etc/systemd/system/gretun-health.timer"
HEALTH_STATE_DIR="/run/gretun-health"
HEALTH_FAIL_LIMIT=3
MAINTENANCE_FLAG="/run/gretun-manager.maintenance"
DIAG_LOG_DIR="/var/log/gretun-manager"
DIAG_EVENT_LOG="$DIAG_LOG_DIR/events.log"
DIAG_DETAIL_LOG="$DIAG_LOG_DIR/diagnostics.log"
DIAG_SERVICE_LOG="$DIAG_LOG_DIR/services.log"
DIAG_EVENT_MAX_BYTES=5242880
DIAG_DETAIL_MAX_BYTES=20971520
# Keep all diagnostic logs in one timezone on both Iran and foreign servers.
# Override when needed: GRETUN_LOG_TIMEZONE=Europe/Berlin /path/to/GRETUN.sh
DIAG_TIMEZONE="${GRETUN_LOG_TIMEZONE:-Asia/Tehran}"
WG_META_DIR="/etc/wgtun-tunnels"
WG_KEY_DIR="$WG_META_DIR/keys"
WG_CONFIG_DIR="/etc/wireguard"
WG_IFACE_PREFIX="wgtun"
# Legacy WSS paths are retained only for upgrade cleanup; v12 cannot create WSS.
WSS_CONFIG_DIR="/etc/gretun-wss"
WSS_BINARY="/usr/local/bin/wstunnel"
WSS_SERVICE_TEMPLATE="/etc/systemd/system/gretun-wss@.service"
GREPLUS_CONFIG_DIR="/etc/greplus-tunnels"
GREPLUS_SERVICE_TEMPLATE="/etc/systemd/system/greplus-tunnel@.service"
GREPLUS_IFACE_PREFIX="greplus"
GREPLUS_KEY_BASE=100000
GREPLUS_FALLBACK_MTU=1440
GREPLUS_DEFAULT_TXQUEUELEN=10000
VIRA7_CONFIG_DIR="/etc/vira7-tunnels"
VIRA7_BINARY="/usr/local/bin/vira7-engine"
VIRA7_SERVICE_TEMPLATE="/etc/systemd/system/vira7-tunnel@.service"
VIRATCP_CONFIG_DIR="/etc/viratcp-tunnels"
VIRATCP_BINARY="/usr/local/bin/viratcp-engine"
VIRATCP_SERVICE_TEMPLATE="/etc/systemd/system/viratcp-tunnel@.service"
HAPROXY_CONFIG="/etc/haproxy/haproxy.cfg"
HAPROXY_BACKUP_DIR="/etc/haproxy/gretun-backups"
HAPROXY_MAXCONN=500000
PERFORMANCE_SYSCTL_FILE="/etc/sysctl.d/99-gretun-performance.conf"
HAPROXY_UDP_SERVICE_NAME="gretun-haproxy-udp.service"
HAPROXY_UDP_SERVICE_UNIT="/etc/systemd/system/${HAPROXY_UDP_SERVICE_NAME}"
HAPROXY_UDP_REPAIR_SERVICE_NAME="gretun-haproxy-udp-repair.service"
HAPROXY_UDP_REPAIR_SERVICE_UNIT="/etc/systemd/system/${HAPROXY_UDP_REPAIR_SERVICE_NAME}"
HAPROXY_UDP_REPAIR_TIMER_NAME="gretun-haproxy-udp-repair.timer"
HAPROXY_UDP_REPAIR_TIMER_UNIT="/etc/systemd/system/${HAPROXY_UDP_REPAIR_TIMER_NAME}"
AGG_CONFIG_DIR="/etc/gretun-aggregate"
AGG_SERVICE_TEMPLATE="/etc/systemd/system/gretun-aggregate@.service"
AGG_IFACE_PREFIX="gtagg"
AGG_PATH_IFACE_PREFIX="ga"
AGG_FAIL_LIMIT=3
WG_RECENT_HANDSHAKE_SECONDS=180
DEPENDENCY_STATE_DIR="/var/lib/gretun-manager/dependencies"
# Color/theme helpers
if [[ -t 1 && -z ${NO_COLOR:-} && ${TERM:-dumb} != dumb ]]; then
  C_RESET='\033[0m'
  C_BOLD='\033[1m'
  C_DIM='\033[2m'
  C_RED='\033[31m'
  C_GREEN='\033[32m'
  C_YELLOW='\033[33m'
  C_BLUE='\033[34m'
  C_MAGENTA='\033[35m'
  C_CYAN='\033[36m'
  C_WHITE='\033[37m'
else
  C_RESET=''; C_BOLD=''; C_DIM=''; C_RED=''; C_GREEN=''; C_YELLOW=''; C_BLUE=''; C_MAGENTA=''; C_CYAN=''; C_WHITE=''
fi
if [[ -n $C_RESET ]]; then
  C_BLUE='\033[94m'
  if [[ $TERM == *256color* || ${COLORTERM:-} == truecolor ]]; then
    C_BLUE='\033[38;5;111m'
    C_MAGENTA='\033[38;5;177m'
    C_CYAN='\033[38;5;81m'
    C_GREEN='\033[38;5;78m'
    C_RED='\033[38;5;203m'
    C_YELLOW='\033[38;5;221m'
    C_WHITE='\033[38;5;253m'
  fi
fi
ui_read() {
  local __prompt __ink=$C_CYAN
  case $1 in
    *[Rr]emove*|*[Dd]elete*|*'Are you sure?'*) __ink=$C_RED ;;
    'Enter to return'*) __ink=$C_DIM ;;
  esac
  printf -v __prompt '%b%s%b' "$__ink" "$1" "$C_RESET"
  read -rp "$__prompt" "$2"
}
ok_msg() { echo -e "${C_GREEN}[OK]${C_RESET} $*"; }
warn_msg() { echo -e "${C_YELLOW}[WARN]${C_RESET} $*"; }
err_msg() { echo -e "${C_RED}[ERR]${C_RESET} $*"; }
info_msg() { echo -e "${C_CYAN}[INFO]${C_RESET} $*"; }
diag_now() {
  TZ="$DIAG_TIMEZONE" date '+%Y-%m-%d %H:%M:%S %z'
}
diag_filename_stamp() {
  TZ="$DIAG_TIMEZONE" date '+%Y%m%d-%H%M%S'
}
diagnostic_prepare_logs() {
  mkdir -p "$DIAG_LOG_DIR" 2>/dev/null || return 1
  touch "$DIAG_EVENT_LOG" "$DIAG_DETAIL_LOG" "$DIAG_SERVICE_LOG" 2>/dev/null || return 1
  chmod 700 "$DIAG_LOG_DIR" 2>/dev/null || true
  chmod 600 "$DIAG_EVENT_LOG" "$DIAG_DETAIL_LOG" "$DIAG_SERVICE_LOG" 2>/dev/null || true
}
diagnostic_install_logrotate() {
  diagnostic_prepare_logs || return 0
  [ -d /etc/logrotate.d ] || return 0
  cat > /etc/logrotate.d/gretun-manager <<'EOF_LOGROTATE'
/var/log/gretun-manager/*.log {
    daily
    size 10M
    rotate 7
    missingok
    notifempty
    compress
    delaycompress
    copytruncate
    su root root
}
EOF_LOGROTATE
}
diagnostic_rotate_file() {
  local file="$1" max_bytes="$2" size=0
  [ -f "$file" ] || return 0
  size="$(stat -c '%s' "$file" 2>/dev/null || echo 0)"
  [[ "$size" =~ ^[0-9]+$ ]] || size=0
  if [ "$size" -ge "$max_bytes" ]; then
    mv -f "$file" "${file}.1" 2>/dev/null || true
    : > "$file" 2>/dev/null || true
    chmod 600 "$file" 2>/dev/null || true
  fi
}
diagnostic_event() {
  local level="${1:-INFO}" component="${2:-manager}" message="${3:-}"
  message="${message//$'\n'/ }"
  diagnostic_prepare_logs || return 0
  diagnostic_rotate_file "$DIAG_EVENT_LOG" "$DIAG_EVENT_MAX_BYTES"
  if command -v flock >/dev/null 2>&1; then
    (
      flock -x 9
      printf '%s [%s] [%s] %s\n' "$(diag_now)" "$level" "$component" "$message" >&9
    ) 9>>"$DIAG_EVENT_LOG" || true
  else
    printf '%s [%s] [%s] %s\n' "$(diag_now)" "$level" "$component" "$message" >> "$DIAG_EVENT_LOG" 2>/dev/null || true
  fi
}
# Save evidence immediately before a repair/restart. This is intentionally
# independent from journald so the reason survives journal rotation/reboots.
diagnostic_capture() {
  local kind="${1:-unknown}" id="${2:-?}" ifc="${3:-}" svc="${4:-}" target="${5:-}" reason="${6:-unspecified}"
  diagnostic_prepare_logs || return 0
  diagnostic_rotate_file "$DIAG_DETAIL_LOG" "$DIAG_DETAIL_MAX_BYTES"
  {
    echo
    echo "======================================================================"
    printf 'Captured : %s\n' "$(diag_now)"
    printf 'Tunnel   : %s %s\n' "$kind" "$id"
    printf 'Reason   : %s\n' "$reason"
    printf 'Service  : %s\n' "${svc:-N/A}"
    printf 'Interface: %s\n' "${ifc:-N/A}"
    printf 'Target   : %s\n' "${target:-N/A}"
    echo "----------------------------------------------------------------------"
    if [ -n "$svc" ] && command -v systemctl >/dev/null 2>&1; then
      echo "[systemd state]"
      systemctl show "$svc" --no-pager \
        -p ActiveState -p SubState -p Result -p NRestarts -p ExecMainStatus \
        -p ExecMainCode -p ActiveEnterTimestamp -p InactiveEnterTimestamp 2>&1 || true
    fi
    if [ -n "$ifc" ]; then
      echo "[interface]"
      ip -details link show dev "$ifc" 2>&1 || true
      ip -4 addr show dev "$ifc" 2>&1 || true
      ip -s link show dev "$ifc" 2>&1 || true
    fi
    if [ -n "$target" ]; then
      target="${target%%/*}"
      echo "[route to target]"
      ip -4 route get "$target" 2>&1 || true
    fi
    echo "[default route]"
    ip -4 route show default 2>&1 || true
    if [ -n "$svc" ] && command -v journalctl >/dev/null 2>&1; then
      echo "[recent service journal: last 5 minutes / 80 lines]"
      TZ="$DIAG_TIMEZONE" journalctl -u "$svc" --since '-5 minutes' -n 80 --no-pager -o short-iso 2>&1 || true
    fi
    echo "[recent kernel network messages]"
    TZ="$DIAG_TIMEZONE" journalctl -k --since '-5 minutes' -n 40 --no-pager -o short-iso 2>&1 || true
    echo "======================================================================"
  } >> "$DIAG_DETAIL_LOG" 2>&1 || true
}
restart_service_with_diagnostics() {
  local kind="$1" id="$2" ifc="$3" svc="$4" target="${5:-}" reason="${6:-health failure}"
  diagnostic_event "ERROR" "$kind-$id" "$reason; automatic restart requested (service=$svc interface=$ifc target=${target:-N/A})"
  diagnostic_capture "$kind" "$id" "$ifc" "$svc" "$target" "$reason"
  if systemctl restart "$svc" >/dev/null 2>&1; then
    diagnostic_event "RESTART" "$kind-$id" "service restart succeeded: $svc"
    return 0
  fi
  diagnostic_event "ERROR" "$kind-$id" "service restart FAILED: $svc"
  return 1
}
diagnostic_service_line() {
  local component="${1:-service}" line="${2:-}"
  diagnostic_prepare_logs || return 0
  if command -v flock >/dev/null 2>&1; then
    (
      flock -x 9
      printf '%s [%s] %s\n' "$(diag_now)" "$component" "$line" >&9
    ) 9>>"$DIAG_SERVICE_LOG" || true
  else
    printf '%s [%s] %s\n' "$(diag_now)" "$component" "$line" >> "$DIAG_SERVICE_LOG" 2>/dev/null || true
  fi
}
# Run reconnecting tunnel engines through a timestamping wrapper so even a
# two-second disconnect emitted by the engine is retained with an exact time.
run_logged_tunnel_engine() {
  local kind="$1" id="$2" binary="$3" config="$4" line rc
  [ -x "$binary" ] || { diagnostic_event "ERROR" "$kind-$id" "engine is missing or not executable: $binary"; return 1; }
  [ -f "$config" ] || { diagnostic_event "ERROR" "$kind-$id" "engine config is missing: $config"; return 1; }
  diagnostic_event "START" "$kind-$id" "engine process started"
  set +e
  "$binary" "$config" 2>&1 | while IFS= read -r line || [ -n "$line" ]; do
    diagnostic_service_line "$kind-$id" "$line"
  done
  rc="${PIPESTATUS[0]}"
  set -e
  if [ "$rc" -eq 0 ]; then
    diagnostic_event "STOP" "$kind-$id" "engine process exited normally"
  else
    diagnostic_event "ERROR" "$kind-$id" "engine process exited with code $rc; systemd will restart it"
  fi
  return "$rc"
}
is_main_menu_token() { [ "${1:-}" = "00" ]; }
return_main_msg() { echo -e "${C_CYAN}Returning to main menu...${C_RESET}"; }
maintenance_is_active() {
  [[ -f "$MAINTENANCE_FLAG" ]] || return 1
  local owner stamp
  read -r owner stamp < "$MAINTENANCE_FLAG" || return 1
  [[ $owner =~ ^[1-9][0-9]*$ ]] && kill -0 "$owner" 2>/dev/null
}
run_maintenance_action() (
  exec 9>/run/gretun-edit.lock || return 1
  flock -n 9 || { err_msg "Another edit is running."; return 1; }
  printf '%s %s\n' "$BASHPID" "$(date +%s)" > "$MAINTENANCE_FLAG" || return 1
  trap 'rm -f "$MAINTENANCE_FLAG"' EXIT
  if [[ $1 == gp_live_update ]]; then fw_auto || return 1; fi
  "$@" || return $?
  if [[ $1 != gp_live_update ]]; then fw_auto || return 1; fi
)
ensure_root() {
  if [ "$(id -u)" -ne 0 ]; then
    echo "This script must be run as root" >&2
    exit 1
  fi
}
detect_local_public_ip() {
  ip -4 route get 1.1.1.1 2>/dev/null | awk '{for(i=1;i<=NF;i++) if($i=="src") {print $(i+1); exit}}'
}
validate_ipv4() {
  local ip="${1:-}"
  local IFS=.
  local -a octets
  [[ "$ip" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]] || return 1
  read -r -a octets <<< "$ip"
  [ "${#octets[@]}" -eq 4 ] || return 1
  local o
  for o in "${octets[@]}"; do
    [[ "$o" =~ ^(0|[1-9][0-9]{0,2})$ ]] || return 1
    [ "$o" -ge 0 ] && [ "$o" -le 255 ] || return 1
  done
}
list_local_ipv4s() {
  ip -o -4 addr show scope global 2>/dev/null | awk '
    {
      split($4,a,"/"); dev=$2; sub(/@.*/, "", dev)
      if (dev ~ /^(tinc|wstun|sshtun|vxplus|gre|greplus|wgtun)[0-9]+$/) {
        id=dev; sub(/^[a-z]+/,"",id)
        kind=dev; sub(/[0-9]+$/,"",kind)
        print 1,id,kind,NR,a[1],dev
      } else print 0,0,"-",NR,a[1],dev
    }' | LC_ALL=C sort -k1,1n -k2,2n -k3,3 -k4,4n |
    awk '{printf "  %-15s %s\n", $5, $6}' || true
}
local_ipv4_is_assigned() {
  local want="$1"
  ip -o -4 addr show scope global 2>/dev/null | awk -v want="$want" '{split($4,a,"/"); if (a[1] == want) found=1} END{exit found ? 0 : 1}'
}
prompt_local_tunnel_ip() {
  local default_ip="${1:-}"
  local prompt_label="${2:-LOCAL server IPv4 for this tunnel}"
  local input detected listed_ips
  detected="$(detect_local_public_ip || true)"
  [ -n "$default_ip" ] || default_ip="$detected"
  ui_group "Local IPv4 addresses"
  listed_ips="$(list_local_ipv4s)"
  if [ -n "$listed_ips" ]; then
    echo "$listed_ips"
  else
    echo "  none detected by iproute2"
  fi

  echo
  if [ -n "$default_ip" ]; then
    ui_read "$prompt_label [$default_ip] (00=menu): " input
    if is_main_menu_token "$input"; then return_main_msg; return 99; fi
    input="${input:-$default_ip}"
  else
    ui_read "$prompt_label (00=menu): " input
    if is_main_menu_token "$input"; then return_main_msg; return 99; fi
  fi
  if ! validate_ipv4 "$input"; then
    echo "Invalid IPv4 address: $input"
    return 1
  fi
  LOCAL_PUBLIC_IP="$input"
}
prompt_remote_public_ip() {
  local default_ip="${1:-}"
  local input
  if [ -n "$default_ip" ]; then
    ui_read "Enter REMOTE server Public IPv4 [$default_ip] (00=menu): " input
    if is_main_menu_token "$input"; then return_main_msg; return 99; fi
    REMOTE_PUBLIC_IP="${input:-$default_ip}"
  else
    ui_read "Enter REMOTE server Public IPv4 (00=menu): " REMOTE_PUBLIC_IP
    if is_main_menu_token "$REMOTE_PUBLIC_IP"; then return_main_msg; return 99; fi
  fi
  if ! validate_ipv4 "$REMOTE_PUBLIC_IP"; then
    echo "Invalid remote IPv4 address: ${REMOTE_PUBLIC_IP:-empty}"
    return 1
  fi
}
ui_width() {
  local width="${COLUMNS:-}"
  if [[ ! $width =~ ^[1-9][0-9]{1,3}$ ]]; then
    width=$(stty size 2>/dev/null | awk '{print $2}') || width=80
  fi
  [[ $width =~ ^[1-9][0-9]{1,3}$ ]] || width=80
  echo "$width"
}
ui_line() {
  local width bar
  width=$(ui_width)
  ((width <= 86)) || width=86
  printf -v bar '%*s' "$((width-1))" ''
  printf '%b%s%b\n' "$C_DIM" "${bar// /-}" "$C_RESET"
}
show_header() {
  local title="${1:-Tunnels}"
  if [[ -z ${HEADER_IP:-} || $((SECONDS - ${HEADER_AT:-0})) -gt 30 ]]; then
    HEADER_IP="$(detect_local_public_ip || true)"; HEADER_IP=${HEADER_IP:-UNKNOWN}; HEADER_AT=$SECONDS
  fi
  if [[ -t 1 && ${TERM:-dumb} != dumb ]]; then clear 2>/dev/null || true; fi
  local display_ip="$HEADER_IP"
  [[ $title != Ping ]] || display_ip=""
  printf '%bGRE-TUN  v%s%b    %s\n' "$C_CYAN$C_BOLD" "$APP_VERSION" "$C_RESET" "$display_ip"
  ui_line
  printf '%b%s%b\n\n' "$C_BOLD$C_BLUE" "$title" "$C_RESET"
}
ui_option() {
  local ink=${3:-$C_CYAN} text=$C_WHITE
  if [[ $ink == "$C_RED" || $ink == "$C_DIM" ]]; then text=$ink; fi
  printf '  %b%4s%b  %b%s%b\n' "$ink" "[$1]" "$C_RESET" "$text" "$2" "$C_RESET"
}
ui_group() {
  printf '\n%b%s%b\n' "$C_BOLD$C_BLUE" "$1" "$C_RESET"
}
ui_action() {
  local rc=0
  "$@" || rc=$?
  if (( rc != 99 )); then pause; fi
  return 0
}
pause() {
  printf '\n'
  ui_read "Enter to return... " _ || exit 0
}


validate_tunnel_id() {
  local id="${1:-}"
  [[ "$id" =~ ^[1-9][0-9]{0,2}$ ]] || return 1
  [ "$id" -ge 1 ] && [ "$id" -le 254 ]
}
validate_port() {
  local port="${1:-}"
  [[ "$port" =~ ^[1-9][0-9]{0,4}$ ]] || return 1
  [ "$port" -ge 1 ] && [ "$port" -le 65535 ]
}
prompt_tunnel_id() {
  local prompt="${1:-Enter tunnel number [1-254]: }"
  ui_read "$prompt" TUNNEL_ID
  if is_main_menu_token "$TUNNEL_ID"; then return_main_msg; return 99; fi
  if ! validate_tunnel_id "$TUNNEL_ID"; then
    echo "Invalid tunnel number. Use a number from 1 to 254."
    return 1
  fi
  TUNNEL_ID="$((10#$TUNNEL_ID))"
}
prompt_role() {
  ui_group "Server role"
  ui_option 1 "Iran"
  ui_option 2 "Kharej"
  echo
  ui_read "Select server role [1-2] (00=menu): " ROLE
  if is_main_menu_token "$ROLE"; then return_main_msg; return 99; fi
  if [[ "$ROLE" != "1" && "$ROLE" != "2" ]]; then
    echo "Invalid selection"
    return 1
  fi
}
ask_tunnel_type() {
  ui_option 1 "GRE" "$C_WHITE"
  ui_option 2 "WireGuard  /  direct or over GRE" "$C_GREEN"
  ui_option 3 "GRE Plus" "$C_BLUE"
  ui_option 4 "tinc  /  TCP only" "$C_MAGENTA"
  ui_option 5 "VXLAN Plus" "$C_CYAN"
  ui_option 6 "WebSocket TLS  /  TCP" "$C_BLUE"
  ui_option 7 "SSH channel  /  TCP" "$C_GREEN"
  ui_option 00 "Back" "$C_DIM"
  echo
  ui_read "Choose [1-7] (00=menu): " TUNNEL_TYPE_CHOICE
  if is_main_menu_token "$TUNNEL_TYPE_CHOICE"; then return_main_msg; return 99; fi
  case "$TUNNEL_TYPE_CHOICE" in
    1) SELECTED_TUNNEL_TYPE="gre" ;;
    2) SELECTED_TUNNEL_TYPE="wireguard" ;;
    3) SELECTED_TUNNEL_TYPE="greplus" ;;
    4) SELECTED_TUNNEL_TYPE=tinc ;;
    6) SELECTED_TUNNEL_TYPE=wstun ;;
    7) SELECTED_TUNNEL_TYPE=sshtun ;;
    5) SELECTED_TUNNEL_TYPE=vxplus ;;
    *) echo "Invalid tunnel type"; return 1 ;;
  esac
}
confirm_yes() {
  local prompt="$1"
  local answer
  ui_read "$prompt [y/N] (00=menu): " answer
  if is_main_menu_token "$answer"; then return_main_msg; return 99; fi
  case "$answer" in
    [Yy]*) return 0 ;;
    *) return 1 ;;
  esac
}
confirm_default_yes() {
  local prompt="$1"
  local answer
  ui_read "$prompt [Y/n] (00=menu): " answer
  if is_main_menu_token "$answer"; then return_main_msg; return 99; fi
  case "$answer" in
    [Nn]*) return 1 ;;
    *) return 0 ;;
  esac
}
write_var() {
  local name="$1"
  local value="${2:-}"
  printf '%s=%q\n' "$name" "$value"
}
# Check first, install only what is missing, and never run a package-index refresh
# on later invocations when all required commands are already available.
ensure_feature_dependencies() {
  local feature="$1"; shift
  local spec cmd pkg missing=0
  local -a packages=()
  for spec in "$@"; do
    cmd="${spec%%:*}"
    pkg="${spec#*:}"
    if ! command -v "$cmd" >/dev/null 2>&1; then
      missing=1
      packages+=("$pkg")
    fi
  done
  [ "$missing" -eq 1 ] || return 0
  # De-duplicate package names before calling the package manager.
  local -A seen_pkg=()
  local -a unique_packages=()
  for pkg in "${packages[@]}"; do
    if [ -z "${seen_pkg[$pkg]+x}" ]; then
      unique_packages+=("$pkg")
      seen_pkg[$pkg]=1
    fi
  done
  info_msg "$feature prerequisites are missing; installing: ${unique_packages[*]}"
  if command -v apt-get >/dev/null 2>&1; then
    # apt-get update is intentionally reached only when a required command is missing.
    DEBIAN_FRONTEND=noninteractive apt-get update || return 1
    DEBIAN_FRONTEND=noninteractive apt-get install -y "${unique_packages[@]}" || return 1
  elif command -v dnf >/dev/null 2>&1; then
    packages=()
    for pkg in "${unique_packages[@]}"; do
      case "$pkg" in iproute2) packages+=(iproute) ;; iputils-ping) packages+=(iputils) ;; *) packages+=("$pkg") ;; esac
    done
    dnf install -y "${packages[@]}" || return 1
  elif command -v yum >/dev/null 2>&1; then
    packages=()
    for pkg in "${unique_packages[@]}"; do
      case "$pkg" in iproute2) packages+=(iproute) ;; iputils-ping) packages+=(iputils) ;; *) packages+=("$pkg") ;; esac
    done
    yum install -y "${packages[@]}" || return 1
  else
    err_msg "No supported package manager found for $feature prerequisites."
    return 1
  fi
  for spec in "$@"; do
    cmd="${spec%%:*}"
    command -v "$cmd" >/dev/null 2>&1 || {
      err_msg "$feature prerequisite is still unavailable after installation: $cmd"
      return 1
    }
  done
  mkdir -p "$DEPENDENCY_STATE_DIR" 2>/dev/null || true
  printf '%s\n' "checked=$(date -u +%FT%TZ)" > "$DEPENDENCY_STATE_DIR/$feature.ok" 2>/dev/null || true
}
# Only install the exact local copy that was reviewed.
install_manager_binary() {
  local source_path="${1:-${BASH_SOURCE[0]:-$0}}"
  local target_dir tmp
  target_dir="$(dirname "$INSTALL_BIN")"
  tmp="${INSTALL_BIN}.tmp.$$"
  mkdir -p "$target_dir" || return 1
  if [[ -f "$INSTALL_BIN" ]] && cmp -s "$source_path" "$INSTALL_BIN"; then return 0; fi
  rm -f "$tmp"
  [[ -f $source_path && -r $source_path ]] || { err_msg "Missing manager source"; return 1; }
  cp -f "$source_path" "$tmp" || { rm -f "$tmp"; return 1; }
  [ -s "$tmp" ] || { rm -f "$tmp"; return 1; }
  bash -n "$tmp" >/dev/null 2>&1 || { rm -f "$tmp"; return 1; }
  chmod 755 "$tmp" || { rm -f "$tmp"; return 1; }
  if [[ -f "$INSTALL_BIN" ]]; then
    cp -p "$INSTALL_BIN" "$tmp.previous" && mv -f "$tmp.previous" "$INSTALL_BIN.previous" || return 1
  fi
  mv -f "$tmp" "$INSTALL_BIN"
}
# -----------------------------
# Shared UDP port + firewall helpers
# -----------------------------
udp_port_is_listening() {
  local port="$1"
  if command -v ss >/dev/null 2>&1; then
    ss -H -lun 2>/dev/null | awk -v port="$port" '
      {for(i=1;i<=NF;i++) if($i ~ ("[:.]" port "$")) found=1}
      END {exit found ? 0 : 1}'
    return $?
  fi
  if command -v netstat >/dev/null 2>&1; then
    netstat -lun 2>/dev/null | awk '{print $4}' | grep -Eq "(^|[:.])$port$"
    return $?
  fi
  return 1
}
udp_port_in_saved_configs() {
  local want="$1"
  local current_type="${2:-}"
  local current_id="${3:-}"
  local f id
  if [ -d "$WG_META_DIR" ]; then
    for f in "$WG_META_DIR"/tunnel-*.conf; do
      [ -e "$f" ] || continue
      id="${f##*/tunnel-}"; id="${id%.conf}"
      [ "$current_type" = "wireguard" ] && [ "$id" = "$current_id" ] && continue
      (
        # shellcheck disable=SC1090
        load_values "$f" 2>/dev/null || exit 1
        [ "${LOCAL_WG_PORT:-}" = "$want" ]
      ) && return 0
    done
  fi
  if [ -d "$VIRA7_CONFIG_DIR" ]; then
    for f in "$VIRA7_CONFIG_DIR"/tunnel-*.conf; do
      [ -e "$f" ] || continue
      id="${f##*/tunnel-}"; id="${id%.conf}"
      (
        # shellcheck disable=SC1090
        load_values "$f" 2>/dev/null || exit 1
        [ "${VIRA7_PORT:-${port:-}}" = "$want" ]
      ) && return 0
    done
  fi
  return 1
}
auto_select_udp_port() {
  local base_port="$1"
  local existing_port="${2:-}"
  local current_type="${3:-}"
  local current_id="${4:-}"
  local candidate
  # If this tunnel already had a saved port, keep it only when it is really free.
  # This prevents WireGuard "Address already in use" when a stale process/interface still owns the old port.
  if [ -n "$existing_port" ]; then
    if ! udp_port_in_saved_configs "$existing_port" "$current_type" "$current_id" && ! udp_port_is_listening "$existing_port"; then
      echo "$existing_port"
      return 0
    fi
    warn_msg "Saved UDP port $existing_port is busy; selecting the next free UDP port..." >&2
  fi
  candidate="$base_port"
  while [ "$candidate" -le 65535 ]; do
    if ! udp_port_in_saved_configs "$candidate" "$current_type" "$current_id" && ! udp_port_is_listening "$candidate"; then
      echo "$candidate"
      return 0
    fi
    candidate=$((candidate + 1))
  done
  echo "No free UDP port found from base $base_port" >&2
  return 1
}
# Accept the manager's %q scalar format without executing configuration files.
load_values() {
  local line key value
  local -A vars=()
  [[ -f $1 && ! -L $1 ]] || return 1
  while IFS= read -r line || [[ -n $line ]]; do
    line=${line%$'\r'}
    [[ $line =~ ^[[:space:]]*(#|$) ]] && continue
    [[ $line =~ ^([A-Za-z_][A-Za-z0-9_]*)=(.*)$ ]] || return 1
    key=${BASH_REMATCH[1]}; value=${BASH_REMATCH[2]}
    case "$key" in
      TUNNEL_TYPE|TUNNEL_ID|TUN_IFACE|TUN_KEY|ROLE|SERVER_ROLE|LOCAL_PUBLIC_IP|REMOTE_PUBLIC_IP|LOCAL_GRE_IP|REMOTE_GRE_IP|LOCAL_GREPLUS_IP|REMOTE_GREPLUS_IP|GREPLUS_MTU|GREPLUS_TUN_KEY|GREPLUS_TXQUEUELEN|WG_IFACE|LOCAL_WG_IP|REMOTE_WG_IP|LOCAL_WG_PORT|REMOTE_WG_PORT|WG_REMOTE_PORT_CONFIRMED|WG_ENDPOINT_MODE|WG_ENDPOINT_IP|WG_TRANSPORT_IFACE|WG_MTU|REMOTE_WG_PUBLIC_KEY|WG_PENDING|EXTRA_ALLOWED_IPS|WG_CONFIG_FILE|WG_PRIVATE_KEY_FILE|WG_PUBLIC_KEY_FILE|VIRA7_PORT|port|GRE_MTU|GREPLUS_MANUAL_MTU|GREPLUS_QUEUE|GREPLUS_VERIFIED) ;;
      *) continue ;;
    esac
    if [[ $value == \"*\" || $value == \'*\' ]]; then value=${value:1:-1}; fi
    value=${value//\\ / }; value=${value//\\,/,}
    [[ $value =~ ^[a-zA-Z0-9_/:.,+=@[:space:]-]*$ ]] || return 1
    vars[$key]=$value
  done < "$1"
  (("${#vars[@]}" > 0)) || return 1
  for key in "${!vars[@]}"; do printf -v "$key" '%s' "${vars[$key]}"; done
}
safe_gre_edit() (
  local type="$1" id="$TUNNEL_ID" file tmp ifc
  validate_ipv4 "$LOCAL_PUBLIC_IP" && validate_ipv4 "$REMOTE_PUBLIC_IP" && [[ $LOCAL_PUBLIC_IP != "$REMOTE_PUBLIC_IP" ]] || return 1
  for tool in ip iptables python3; do command -v "$tool" >/dev/null || { err_msg "Missing $tool"; return 1; }; done
  file="$("${type}_config_file" "$id")"; ifc="$("${type}_iface" "$id")"
  tmp="$(mktemp -d)" || return 1
  trap 'rm -rf "$tmp"' EXIT
  if [[ $type == gre && $id == 1 && ! -f $file && -f $GRE_LEGACY_CONF_FILE ]]; then file="$GRE_LEGACY_CONF_FILE"; fi
  if [[ -f $file ]]; then
    cp -p "$file" "$tmp/config" || return 1
    ( "${type}_load_config" "$id" && validate_ipv4 "$REMOTE_PUBLIC_IP" && validate_ipv4 "$LOCAL_PUBLIC_IP" ) || { err_msg "Invalid original config"; return 1; }
  elif ip link show dev "$ifc" >/dev/null 2>&1; then
    err_msg "Unmanaged interface $ifc exists; refusing replacement."; return 1
  fi
  if "${type}_create_tunnel" 1; then return 0; fi
  if [[ -f $tmp/config ]]; then
    cp -p "$tmp/config" "$file" && "${type}_load_config" "$id" && "${type}_create_tunnel" 0 &&
      warn_msg "Previous interface restored. Check service and routes." || err_msg "Restore failed. Inspect $file"
  fi
  return 1
)
fw_rule() {
  local owner=$1 chain=$2; shift 2
  local -a spec=("$@" -m comment --comment "gretun-link-$owner" -j ACCEPT)
  iptables -w 5 -C "$chain" "${spec[@]}" 2>/dev/null ||
    iptables -w 5 -A "$chain" "${spec[@]}"
}
fw_remove() {
  python3 - "$1" <<'PYFW'
import subprocess as s,sys,shlex
p=['iptables','-w','5']
for line in s.check_output(p+['-S'],text=True).splitlines():
 if 'gretun-link-' not in line: continue
 row=shlex.split(line)
 if row[0]=='-A' and '--comment' in row and row[row.index('--comment')+1]=='gretun-link-'+sys.argv[1]:
  s.run(p+['-D']+row[1:],check=True)
PYFW
}
link_rules() {
  local iface=$1 peer=$2
  validate_ipv4 "$peer" && validate_ipv4 "$REMOTE_PUBLIC_IP" && validate_ipv4 "$LOCAL_PUBLIC_IP" || return 1
  fw_rule "$iface" INPUT -p gre -s "$REMOTE_PUBLIC_IP" -d "$LOCAL_PUBLIC_IP" &&
  fw_rule "$iface" OUTPUT -p gre -s "$LOCAL_PUBLIC_IP" -d "$REMOTE_PUBLIC_IP" &&
  inner_rules "$iface" "$peer"
}
inner_rules() {
  local iface=$1 peer=$2
  fw_rule "$iface" INPUT -i "$iface" -s "$peer" &&
  fw_rule "$iface" OUTPUT -o "$iface" -d "$peer" &&
  fw_rule "$iface" FORWARD -i "$iface" -s "$peer" &&
  fw_rule "$iface" FORWARD -o "$iface" -d "$peer"
}

tunnel_iface_is_up() {
  local ifc="${1:-}"
  [ -n "$ifc" ] || return 1
  ip -o link show dev "$ifc" 2>/dev/null | grep -Eq '(<|,)UP(,|>)'
}
apply_tunnel_sysctls() {
  enable_ip_forward || return 1
  local iface="${1:-}"
  [[ "$iface" =~ ^(gre|greplus|wgtun)[0-9]+$ ]] || return 0
  local knob="/proc/sys/net/ipv4/conf/$iface/rp_filter"
  if [[ -e "$knob" && $(<"$knob") != 0 ]]; then echo 0 > "$knob" || return 1; fi
}
# Keep the public peer reachable through the physical uplink. This avoids a
# recursive route after overlay routes are added or restored by other tools.
ensure_public_endpoint_route() {
  local remote_ip="${1:-}"
  local local_ip="${2:-}"
  local route dev gateway
  validate_ipv4 "$remote_ip" || return 0
  validate_ipv4 "$local_ip" || return 0
  [ "$remote_ip" != "$local_ip" ] || return 0
  route="$(ip -4 route get "$remote_ip" from "$local_ip" 2>/dev/null | head -n 1 || true)"
  dev="$(awk '{for(i=1;i<=NF;i++) if($i=="dev") {print $(i+1); exit}}' <<< "$route")"
  gateway="$(awk '{for(i=1;i<=NF;i++) if($i=="via") {print $(i+1); exit}}' <<< "$route")"
  case "$dev" in
    gre*|wgtun*|ga*|gtagg*|"")
      route="$(ip -4 route get 1.1.1.1 from "$local_ip" 2>/dev/null | head -n 1 || true)"
      dev="$(awk '{for(i=1;i<=NF;i++) if($i=="dev") {print $(i+1); exit}}' <<< "$route")"
      gateway="$(awk '{for(i=1;i<=NF;i++) if($i=="via") {print $(i+1); exit}}' <<< "$route")"
      ;;
  esac
  [ -n "$dev" ] || return 0
  case "$dev" in gre*|wgtun*|ga*|gtagg*) return 0 ;; esac
  # Respect host routes installed by the operator or another uplink.
  if [[ -n $(ip -4 route show exact "$remote_ip/32" 2>/dev/null) ]]; then return 0; fi
  if [ -n "$gateway" ]; then
    ip -4 route add "$remote_ip/32" via "$gateway" dev "$dev" src "$local_ip" metric 5 2>/dev/null || true
  else
    ip -4 route add "$remote_ip/32" dev "$dev" src "$local_ip" metric 5 2>/dev/null || true
  fi
}
quick_tunnel_ping() {
  local ifc="${1:-}"
  local target="${2:-}"
  target="${target%%/*}"
  [ -n "$ifc" ] && [ -n "$target" ] || return 1
  tunnel_iface_is_up "$ifc" || return 1
  ping -n -I "$ifc" -c 1 -W 2 "$target" >/dev/null 2>&1
}
# A recent authenticated handshake is stronger evidence of a working
# WireGuard transport than an ICMP probe, especially while the path is full.
wg_iface_has_recent_handshake() {
  local ifc="${1:-}" max_age="${2:-$WG_RECENT_HANDSHAKE_SECONDS}"
  local latest now
  [ -n "$ifc" ] && command -v wg >/dev/null 2>&1 || return 1
  latest="$(wg show "$ifc" latest-handshakes 2>/dev/null | awk '$2 > m {m=$2} END {print m+0}')"
  [[ "$latest" =~ ^[0-9]+$ ]] && [ "$latest" -gt 0 ] || return 1
  now="$(date +%s)"
  [ $((now - latest)) -le "$max_age" ]
}
transport_has_recent_wg_handshake() (
  local transport_type="$1" transport_id="$2" ids wg_id
  ids="$(wg_collect_ids 2>/dev/null || true)"
  while IFS= read -r wg_id; do
    [ -n "$wg_id" ] || continue
    if wg_uses_transport_tunnel "$wg_id" "$transport_type" "$transport_id" && \
       wg_iface_has_recent_handshake "$(wg_iface_name "$wg_id")"; then
      return 0
    fi
  done <<< "$ids"
  return 1
)
health_counter_reset() {
  local kind="$1" id="$2" file previous=""
  file="$HEALTH_STATE_DIR/${kind}-${id}.fail"
  if [ -f "$file" ]; then
    previous="$(cat "$file" 2>/dev/null || true)"
    diagnostic_event "RECOVERED" "$kind-$id" "health check recovered after ${previous:-unknown} consecutive failure(s)"
  fi
  rm -f "$file" 2>/dev/null || true
}
health_counter_fail() {
  local kind="$1" id="$2" file count
  mkdir -p "$HEALTH_STATE_DIR" 2>/dev/null || true
  file="$HEALTH_STATE_DIR/${kind}-${id}.fail"
  count="$(cat "$file" 2>/dev/null || echo 0)"
  [[ "$count" =~ ^[0-9]+$ ]] || count=0
  count=$((count + 1))
  printf '%s\n' "$count" > "$file"
  printf '%s\n' "$count"
}
restart_wg_dependents_for_transport() (
  local transport_type="$1" transport_id="$2"
  local ids wg_id svc
  command -v systemctl >/dev/null 2>&1 || return 0
  ids="$(wg_collect_ids 2>/dev/null || true)"
  while IFS= read -r wg_id; do
    [ -n "$wg_id" ] || continue
    if wg_uses_transport_tunnel "$wg_id" "$transport_type" "$transport_id"; then
      wg_load_meta "$wg_id" || continue
      [ -n "${REMOTE_WG_PUBLIC_KEY:-}" ] || continue
      svc="$(wg_service_name "$wg_id")"
      if systemctl is-enabled --quiet "$svc" 2>/dev/null; then
        wg_apply_firewall_rules "$wg_id" >/dev/null 2>&1 || true
        diagnostic_event "RESTART" "wireguard-$wg_id" "restart triggered because transport $transport_type-$transport_id was repaired"
        if systemctl restart "$svc" >/dev/null 2>&1; then
          diagnostic_event "RESTART" "wireguard-$wg_id" "dependent service restart succeeded: $svc"
        else
          diagnostic_event "ERROR" "wireguard-$wg_id" "dependent service restart FAILED: $svc"
        fi
      fi
    fi
  done <<< "$ids"
)
install_health_monitor() {
  command -v systemctl >/dev/null 2>&1 || return 0
  mkdir -p "$(dirname "$INSTALL_BIN")" "$HEALTH_STATE_DIR" 2>/dev/null || true
  diagnostic_install_logrotate || true
  if [ ! -s "$INSTALL_BIN" ]; then
    install_manager_binary >/dev/null 2>&1 || return 1
  fi
  cat > "$HEALTH_SERVICE_UNIT" <<EOF_HEALTH_SERVICE
[Unit]
Description=GRE/GRE Plus/WireGuard dependency-aware health check
After=network-online.target
Wants=network-online.target
[Service]
Type=oneshot
ExecStart=/bin/bash $INSTALL_BIN --service health-check-all
StandardOutput=append:$DIAG_SERVICE_LOG
StandardError=append:$DIAG_SERVICE_LOG
EOF_HEALTH_SERVICE
  cat > "$HEALTH_TIMER_UNIT" <<'EOF_HEALTH_TIMER'
[Unit]
Description=Run GRE/GRE Plus/WireGuard health check periodically
[Timer]
OnBootSec=25s
OnUnitActiveSec=20s
AccuracySec=3s
RandomizedDelaySec=2s
Persistent=true
Unit=gretun-health.service
[Install]
WantedBy=timers.target
EOF_HEALTH_TIMER
  systemctl daemon-reload >/dev/null 2>&1 || return 1
  systemctl enable --now gretun-health.timer >/dev/null 2>&1 || return 1
}
# GRE uses a persistent supervisor instead of a oneshot service. A oneshot unit
# can remain "active" after the kernel interface has disappeared, which prevents
# systemd from repairing it. The supervisor verifies both interface presence and
# inner reachability, then recreates only this GRE and restarts dependent WG.
gre_supervisor() {
  local id="${1:-}" ifc target failures=0
  validate_tunnel_id "$id" || return 1
  trap 'exit 0' TERM INT HUP
  while true; do
    if maintenance_is_active; then
      sleep "$GRE_SUPERVISOR_INTERVAL" & wait $! || true
      continue
    fi
    if ! gre_load_config "$id"; then
      echo "GRE supervisor: missing config for tunnel $id" >&2
      diagnostic_event "ERROR" "gre-$id" "supervisor stopped: saved configuration is missing or invalid"
      return 1
    fi
    ifc="$(gre_iface "$id")"
    target="${REMOTE_GRE_IP:-$(gre_remote_inner_ip_for_role "$id" "${ROLE:-2}")}"
    if ! iptables -w 3 -C INPUT -p gre -s "$REMOTE_PUBLIC_IP" -d "$LOCAL_PUBLIC_IP" -m comment --comment "gretun-link-$ifc" -j ACCEPT 2>/dev/null; then
      gre_apply_firewall_rules "$id" || diagnostic_event WARN "$ifc" "Firewall repair failed"
    fi
    if ! tunnel_iface_is_up "$ifc"; then
      if [ "$AUTO_REPAIR_MISSING_INTERFACE" -eq 1 ]; then
        echo "GRE supervisor: $ifc is missing/down; recreating tunnel $id" >&2
        diagnostic_event "ERROR" "gre-$id" "interface $ifc is missing/down; recreating tunnel"
        diagnostic_capture "gre" "$id" "$ifc" "$(gre_service_name "$id")" "$target" "interface missing or down"
        if gre_create_tunnel 0; then
          diagnostic_event "RESTART" "gre-$id" "tunnel recreation succeeded after interface disappeared"
          failures=0
          restart_wg_dependents_for_transport gre "$id"
        else
          diagnostic_event "ERROR" "gre-$id" "tunnel recreation FAILED after interface disappeared"
          sleep "$GRE_SUPERVISOR_INTERVAL"
          continue
        fi
      else
        diagnostic_event "ERROR" "gre-$id" "interface $ifc is missing/down; automatic repair is disabled"
      fi
    elif transport_has_recent_wg_handshake gre "$id" || quick_tunnel_ping "$ifc" "$target"; then
      if [ "$failures" -gt 0 ]; then
        diagnostic_event "RECOVERED" "gre-$id" "inner reachability recovered after $failures failed probe(s); tunnel was not recreated"
      fi
      failures=0
    else
      failures=$((failures + 1))
      # Log the first few failures, then only once every ~5 minutes to avoid log spam.
      if [ "$failures" -le "$GRE_SUPERVISOR_FAIL_LIMIT" ] || [ $((failures % 30)) -eq 0 ]; then
        diagnostic_event "WARN" "gre-$id" "inner reachability probe failed ($failures), interface=$ifc target=$target; live tunnel left untouched"
      fi
      if [ "$AUTO_REPAIR_ON_PROBE_FAILURE" -eq 1 ] && [ "$failures" -ge "$GRE_SUPERVISOR_FAIL_LIMIT" ]; then
        diagnostic_capture "gre" "$id" "$ifc" "$(gre_service_name "$id")" "$target" "$failures consecutive inner reachability failures"
        if gre_create_tunnel 0; then
          diagnostic_event "RESTART" "gre-$id" "tunnel recreation succeeded after $failures failed probes"
          restart_wg_dependents_for_transport gre "$id"
        else
          diagnostic_event "ERROR" "gre-$id" "tunnel recreation FAILED after $failures failed probes"
        fi
        failures=0
      elif [ "$failures" -eq "$GRE_SUPERVISOR_FAIL_LIMIT" ]; then
        diagnostic_event "INFO" "gre-$id" "probe threshold reached, but auto-recreate-on-probe-failure is disabled"
      fi
    fi
    sleep "$GRE_SUPERVISOR_INTERVAL" &
    wait $! || true
  done
}
gre_write_service_template() {
  cat > "$GRE_SERVICE_TEMPLATE" <<EOF_SERVICE
[Unit]
Description=Normal GRE Tunnel %i Self-Healing Service
After=network-online.target
Wants=network-online.target
StartLimitIntervalSec=0
[Service]
Type=simple
ExecStart=/bin/bash $INSTALL_BIN --service supervise-gre %i
Restart=on-failure
RestartSec=2
TimeoutStopSec=10
LimitNOFILE=262144
StandardOutput=append:$DIAG_SERVICE_LOG
StandardError=append:$DIAG_SERVICE_LOG
[Install]
WantedBy=multi-user.target
EOF_SERVICE
}
tunnel_health_check_all() {
  # Do not fight a manual create/remove/reset operation. The flag self-expires
  # after 15 minutes so an interrupted SSH session cannot disable healing forever.
  maintenance_is_active && return 0
  exec 7>/run/gretun-health.flock || return 1
  flock -n 7 || return 0
  local ids id ifc svc target count transport_ok
  # GRE first: the persistent service handles inner-ping repair itself. Here we
  # only revive a stopped service or a missing interface immediately.
  ids="$(gre_collect_ids || true)"
  while IFS= read -r id; do
    [ -n "$id" ] || continue
    svc="$(gre_service_name "$id")"
    if systemctl is-enabled --quiet "$svc" 2>/dev/null; then
      ifc="$(gre_iface "$id")"
      if ! systemctl is-active --quiet "$svc" 2>/dev/null; then
        restart_service_with_diagnostics "gre" "$id" "$ifc" "$svc" "" "supervisor service inactive during periodic health check" || true
      elif ! tunnel_iface_is_up "$ifc"; then
        # The active supervisor owns interface recovery. Do not restart it here and race its repair.
        diagnostic_event "WARN" "gre-$id" "interface $ifc is missing/down; active supervisor will handle recovery"
      fi
    fi
  done <<< "$ids"
  # GRE Plus is independent of normal GRE and has its own interface/service.
  ids="$(greplus_collect_ids || true)"
  while IFS= read -r id; do
    [ -n "$id" ] || continue
    svc="$(greplus_service_name "$id")"
    if systemctl is-enabled --quiet "$svc" 2>/dev/null; then
      ifc="$(greplus_iface "$id")"
      if ! systemctl is-active --quiet "$svc" 2>/dev/null; then
        restart_service_with_diagnostics "greplus" "$id" "$ifc" "$svc" "" "supervisor service inactive during periodic health check" || true
      elif ! tunnel_iface_is_up "$ifc"; then
        # The active supervisor owns interface recovery. Do not restart it here and race its repair.
        diagnostic_event "WARN" "greplus-$id" "interface $ifc is missing/down; active supervisor will handle recovery"
      fi
    fi
  done <<< "$ids"
  # WireGuard is checked last so its GRE/GRE Plus transport is repaired first.
  ids="$(wg_collect_ids || true)"
  while IFS= read -r id; do
    [ -n "$id" ] || continue
    wg_load_meta "$id" || continue
    [ -n "${REMOTE_WG_PUBLIC_KEY:-}" ] || continue
    svc="$(wg_service_name "$id")"
    systemctl is-enabled --quiet "$svc" 2>/dev/null || continue
    ifc="$(wg_iface_name "$id")"
    target="${REMOTE_WG_IP:-}"
    transport_ok=1
    case "${WG_ENDPOINT_MODE:-public}" in
      gre|greplus)
        if ! tunnel_iface_is_up "${WG_TRANSPORT_IFACE:-}"; then transport_ok=0; fi
        ;;
    esac
    if [ "$transport_ok" -ne 1 ]; then
      diagnostic_event "WARN" "wireguard-$id" "health check skipped because transport interface ${WG_TRANSPORT_IFACE:-unknown} is down"
      health_counter_reset wireguard "$id"
      continue
    fi
    wg_apply_firewall_rules "$id" >/dev/null 2>&1 || true
    if ! systemctl is-active --quiet "$svc" 2>/dev/null || ! tunnel_iface_is_up "$ifc"; then
      restart_service_with_diagnostics "wireguard" "$id" "$ifc" "$svc" "$target" "service inactive or interface missing" || true
      health_counter_reset wireguard "$id"
    elif wg_iface_has_recent_handshake "$ifc" || quick_tunnel_ping "$ifc" "$target"; then
      health_counter_reset wireguard "$id"
    else
      count="$(health_counter_fail wireguard "$id")"
      if [ "$count" -le "$HEALTH_FAIL_LIMIT" ] || [ $((count % 15)) -eq 0 ]; then
        diagnostic_event "WARN" "wireguard-$id" "handshake is stale and inner ping failed ($count), interface=$ifc target=$target; interface left untouched"
      fi
      if [ "$AUTO_REPAIR_ON_PROBE_FAILURE" -eq 1 ] && [ "$count" -ge "$HEALTH_FAIL_LIMIT" ]; then
        restart_service_with_diagnostics "wireguard" "$id" "$ifc" "$svc" "$target" "$count stale-handshake/inner-ping failures" || true
        health_counter_reset wireguard "$id"
      elif [ "$count" -eq "$HEALTH_FAIL_LIMIT" ]; then
        diagnostic_event "INFO" "wireguard-$id" "probe threshold reached, but auto-restart-on-probe-failure is disabled"
      fi
    fi
  done <<< "$ids"
  # HAProxy UDP companions are checked last. This is intentionally lightweight:
  # when all four managed rules exist for every TCP row, nothing is changed.
  # If firewall/NAT rules disappear, run the same rebuild+verify logic as menu option 8.
  haproxy_udp_self_heal_check || diagnostic_event WARN haproxy "Managed rule verification failed"
}
# -----------------------------
# GRE helpers
# -----------------------------
gre_iface() {
  echo "gre$1"
}
gre_config_file() {
  echo "$GRE_CONFIG_DIR/tunnel-$1.conf"
}
gre_service_name() {
  echo "gre-tunnel@$1.service"
}
gre_print_service_failure() {
  local id="$1"
  local svc
  svc="$(gre_service_name "$id")"
  echo "GRE service failed to start: $svc" >&2
  echo "Useful debug commands:" >&2
  echo "  systemctl status $svc --no-pager -l" >&2
  echo "  journalctl -xeu $svc --no-pager" >&2
  echo >&2
  systemctl status "$svc" --no-pager -l 2>/dev/null || true
  journalctl -u "$svc" -n 30 --no-pager 2>/dev/null || true
}
gre_print_ip_plan() {
  local id="$1"
  echo "Normal GRE tunnel $id plan:"
  echo "  Interface       : gre$id"
  echo "  Config file     : $GRE_CONFIG_DIR/tunnel-$id.conf"
  echo "  Service         : gre-tunnel@$id.service"
  echo "  GRE key         : $id"
  echo "  Iran role IP    : 10.10.$id.1/30"
  echo "  Kharej role IP  : 10.10.$id.2/30"
}
gre_inner_ip_for_role() {
  local id="$1"
  local role="$2"
  if [ "$role" = "1" ]; then
    echo "10.10.$id.1"
  else
    echo "10.10.$id.2"
  fi
}
gre_remote_inner_ip_for_role() {
  local id="$1"
  local role="$2"
  if [ "$role" = "1" ]; then
    echo "10.10.$id.2"
  else
    echo "10.10.$id.1"
  fi
}
gre_save_config() {
  if ! validate_tunnel_id "${TUNNEL_ID:-}"; then
    echo "Cannot save GRE config: invalid tunnel number" >&2
    return 1
  fi
  mkdir -p "$GRE_CONFIG_DIR" || return 1
  local file temporary
  file="$(gre_config_file "$TUNNEL_ID")"
  temporary="$(mktemp "$GRE_CONFIG_DIR/.config.XXXXXX")" || return 1
  {
    write_var TUNNEL_TYPE "gre"
    write_var TUNNEL_ID "$TUNNEL_ID"
    write_var TUN_IFACE "$TUN_IFACE"
    write_var TUN_KEY "$TUN_KEY"
    write_var GRE_MTU "${GRE_MTU:-1390}"
    write_var ROLE "$ROLE"
    write_var LOCAL_PUBLIC_IP "$LOCAL_PUBLIC_IP"
    write_var REMOTE_PUBLIC_IP "$REMOTE_PUBLIC_IP"
    write_var LOCAL_GRE_IP "$LOCAL_GRE_IP"
    write_var REMOTE_GRE_IP "$REMOTE_GRE_IP"
  } > "$temporary" || { rm -f "$temporary"; return 1; }
  chmod 600 "$temporary" || { rm -f "$temporary"; return 1; }
  mv -f "$temporary" "$file" || return 1
  echo "Saved GRE tunnel $TUNNEL_ID configuration to $file"
}
gre_load_config() {
  local id="${1:-${TUNNEL_ID:-}}"
  if ! validate_tunnel_id "$id"; then
    return 1
  fi
  # Do not let values loaded for a previous GRE tunnel leak into this one.
  # This was especially dangerous for TUN_KEY: selecting gre3 after gre1
  # could incorrectly reuse key 1 and make the kernel report "File exists".
  GRE_MTU=1390
  TUN_IFACE=""
  TUN_KEY=""
  ROLE=""
  LOCAL_PUBLIC_IP=""
  REMOTE_PUBLIC_IP=""
  LOCAL_GRE_IP=""
  REMOTE_GRE_IP=""
  local file
  file="$(gre_config_file "$id")"
  if [ -f "$file" ]; then
    # shellcheck disable=SC1090
    load_values "$file" || return 1
    TUNNEL_ID="$id"
    TUN_IFACE="$(gre_iface "$id")"
    # GRE keys are intentionally fixed to the tunnel number in this manager.
    # Ignore stale/incorrect values from older config files.
    TUN_KEY="$id"
    return 0
  fi
  # Backward compatibility for old single-tunnel installs.
  if [ "$id" = "1" ] && [ -f "$GRE_LEGACY_CONF_FILE" ]; then
    # shellcheck disable=SC1090
    load_values "$GRE_LEGACY_CONF_FILE" || return 1
    TUNNEL_ID="1"
    TUN_IFACE="gre1"
    TUN_KEY="1"
    return 0
  fi
  return 1
}
gre_collect_ids() {
  {
    if [ -d "$GRE_CONFIG_DIR" ]; then
      local f id
      for f in "$GRE_CONFIG_DIR"/tunnel-*.conf; do
        [ -e "$f" ] || continue
        id="${f##*/tunnel-}"
        id="${id%.conf}"
        validate_tunnel_id "$id" && echo "$id"
      done
    fi
    if [ -f "$GRE_LEGACY_CONF_FILE" ]; then
      echo "1"
    fi
    ip -o link show 2>/dev/null | awk -F': ' '{print $2}' | cut -d'@' -f1 | grep -E '^gre[0-9]+$' | sed 's/^gre//' | awk '$1 >= 1 && $1 <= 254' || true
  } | sort -n -u
}
gre_create_tunnel() {
  local interactive=${1:-0}
  if ! validate_tunnel_id "${TUNNEL_ID:-}"; then
    echo "Invalid tunnel number. Use 1 to 254." >&2
    return 1
  fi
  TUN_IFACE="$(gre_iface "$TUNNEL_ID")"
  # Always use the tunnel number as the GRE key. Never inherit a key from
  # another tunnel that was loaded earlier in the same manager session.
  TUN_KEY="$TUNNEL_ID"
  LOCAL_PUBLIC_IP="${LOCAL_PUBLIC_IP:-$(detect_local_public_ip)}"
  if [ -z "${LOCAL_PUBLIC_IP:-}" ]; then
    echo "Failed to detect local public IPv4" >&2
    return 1
  fi
  if [ "$ROLE" == "1" ]; then
    SERVER_ROLE="IRAN"
    LOCAL_GRE_IP="10.10.$TUNNEL_ID.1/30"
    REMOTE_GRE_IP="10.10.$TUNNEL_ID.2"
  else
    SERVER_ROLE="KHAREJ"
    LOCAL_GRE_IP="10.10.$TUNNEL_ID.2/30"
    REMOTE_GRE_IP="10.10.$TUNNEL_ID.1"
  fi
  echo "[*] Local server public IP: $LOCAL_PUBLIC_IP"
  echo "[*] Tunnel type: Normal GRE"
  echo "[*] Tunnel number: $TUNNEL_ID"
  echo "[*] Interface: $TUN_IFACE"
  echo "[*] GRE key: $TUN_KEY"
  echo "[*] Server role: $SERVER_ROLE"
  echo "[*] Remote server public IP: $REMOTE_PUBLIC_IP"
  if ! local_ipv4_is_assigned "$LOCAL_PUBLIC_IP"; then
    echo "Selected GRE local/bind IP is not assigned on this server: $LOCAL_PUBLIC_IP" >&2
    echo "Available local IPv4 addresses:" >&2
    list_local_ipv4s >&2
    return 1
  fi
  ensure_public_endpoint_route "$REMOTE_PUBLIC_IP" "$LOCAL_PUBLIC_IP"
  modprobe gre || true
  modprobe ip_gre || true
  # Remove only this GRE interface so other GRE/WireGuard tunnels stay intact.
  ip link set "$TUN_IFACE" down 2>/dev/null || true
  ip tunnel del "$TUN_IFACE" 2>/dev/null || true
  if ! ip tunnel add "$TUN_IFACE" mode gre local "$LOCAL_PUBLIC_IP" remote "$REMOTE_PUBLIC_IP" key "$TUN_KEY" nopmtudisc; then
    echo "Failed to create $TUN_IFACE (local=$LOCAL_PUBLIC_IP remote=$REMOTE_PUBLIC_IP key=$TUN_KEY)." >&2
    echo "Another GRE interface may already use the same local/remote/key tuple." >&2
    echo "Current GRE interfaces:" >&2
    ip -d tunnel show 2>/dev/null >&2 || true
    return 1
  fi
  if ! ip addr replace "$LOCAL_GRE_IP" dev "$TUN_IFACE"; then
    echo "Failed to assign $LOCAL_GRE_IP to $TUN_IFACE" >&2
    ip tunnel del "$TUN_IFACE" 2>/dev/null || true
    return 1
  fi
  if ! ip link set "$TUN_IFACE" mtu "${GRE_MTU:-1390}" txqueuelen 1000 || ! ip link set "$TUN_IFACE" up; then
    echo "Failed to bring $TUN_IFACE up" >&2
    ip tunnel del "$TUN_IFACE" 2>/dev/null || true
    return 1
  fi
  if ! ip link show "$TUN_IFACE" >/dev/null 2>&1; then
    echo "GRE interface creation failed" >&2
    ip tunnel del "$TUN_IFACE" 2>/dev/null || true
    return 1
  fi
  enable_ip_forward
  apply_tunnel_sysctls "$TUN_IFACE" || return 1
  link_rules "$TUN_IFACE" "$REMOTE_GRE_IP" || return 1
  echo "[OK] GRE tunnel created as $TUN_IFACE"
  echo "Local GRE IP : $LOCAL_GRE_IP"
  echo "Remote GRE IP: $REMOTE_GRE_IP"
  if [ "$interactive" -eq 1 ]; then
    # Fewer questions: save and enable persistence automatically.
    gre_save_config || return 1
    if [ -f "$(gre_config_file "$TUNNEL_ID")" ] && command -v systemctl >/dev/null 2>&1; then
      if gre_install_service "$TUNNEL_ID"; then
        echo "GRE persistence enabled for $(gre_service_name "$TUNNEL_ID")."
      else
        err_msg "GRE service failed"
        return 1
      fi
    fi
  fi
}
gre_menu_config_tunnel() {
  show_header "Configure Normal GRE Tunnel"
  prompt_role || return
  local GRE_MTU=1390 selected_role existing_local_ip existing_remote_ip
  selected_role="$ROLE"
  echo
  existing_local_ip=""; existing_remote_ip=""
  ROLE="$selected_role"
  echo
  gre_print_ip_plan "$TUNNEL_ID"
  echo
  echo "For servers with multiple IP addresses, choose the exact LOCAL IPv4 that should be used by this tunnel."
  echo "GRE will bind to this address with: ip tunnel ... local <LOCAL_IP>"
  prompt_local_tunnel_ip "${existing_local_ip:-$(detect_local_public_ip || true)}" "Enter LOCAL server Public IPv4 for GRE bind" || return
  echo
  prompt_remote_public_ip "$existing_remote_ip" || return
  echo
  local mtu_input
  ui_read "GRE MTU [Enter=${GRE_MTU:-1390}, 00=back]: " mtu_input || return 99
  [[ $mtu_input != 00 ]] || return 99
  GRE_MTU="${mtu_input:-${GRE_MTU:-1390}}"
  valid_mtu "$GRE_MTU" || return 1
  run_maintenance_action safe_gre_edit gre || { err_msg "GRE edit failed"; return 1; }
}
gre_remove_one_tunnel() {
  local id="$1"
  local ifc file
  ifc="$(gre_iface "$id")"
  file="$(gre_config_file "$id")"
  [[ -f $file || ( $id == 1 && -f $GRE_LEGACY_CONF_FILE ) ]] || { err_msg "Refusing unmanaged $ifc"; return 1; }
  echo "Removing GRE tunnel $id ($ifc)..."
  if command -v systemctl >/dev/null 2>&1; then
    systemctl disable --now "$(gre_service_name "$id")" 2>/dev/null || true
  fi
  ip link set dev "$ifc" down 2>/dev/null || true
  if ip tunnel del "$ifc" 2>/dev/null; then
    echo "- $ifc removed with 'ip tunnel del'"
  elif ip link delete "$ifc" 2>/dev/null; then
    echo "- $ifc removed with 'ip link delete'"
  else
    echo "- $ifc was not found or could not be removed automatically."
  fi
  if ip link show dev "$ifc" >/dev/null 2>&1; then err_msg "Interface still exists"; return 1; fi
  fw_remove "$ifc" || return 1
  rm -f "$file" || return 1
  if [ "$id" = "1" ]; then
    rm -f "$GRE_LEGACY_CONF_FILE"
  fi
  echo "- Config removed: $file"
  if command -v systemctl >/dev/null 2>&1; then
    systemctl daemon-reload || true
  fi
  echo "[OK] GRE tunnel $id removed."
}
gre_install_service() {
  local id="${1:-${TUNNEL_ID:-}}"
  if ! validate_tunnel_id "$id"; then
    echo "Cannot install GRE service: invalid tunnel number" >&2
    return 1
  fi
  if ! command -v systemctl >/dev/null 2>&1; then
    echo "systemctl not available on this system; cannot install GRE service." >&2
    return 1
  fi
  mkdir -p "$(dirname "$INSTALL_BIN")"
  if ! install_manager_binary; then
    echo "Failed to install the persistent manager copy at $INSTALL_BIN" >&2
    return 1
  fi
  gre_write_service_template
  install_health_monitor
  if [ -f "$GRE_LEGACY_SERVICE_UNIT" ]; then
    systemctl disable --now gre-tunnel.service 2>/dev/null || true
    rm -f "$GRE_LEGACY_SERVICE_UNIT"
  fi
  systemctl daemon-reload
  systemctl enable "$(gre_service_name "$id")" || return 1
  if systemctl restart "$(gre_service_name "$id")"; then
    echo "GRE service installed, enabled, and started for boot ($(gre_service_name "$id"))"
    return 0
  fi
  gre_print_service_failure "$id"
  return 1
}
gre_service_start() {
  local id="${1:-${TUNNEL_ID:-}}"
  if ! validate_tunnel_id "$id"; then
    echo "GRE service start needs a tunnel number, e.g. --service start-gre 1" >&2
    return 1
  fi
  if gre_load_config "$id"; then
    echo "Starting GRE tunnel $id from saved config..."
    gre_create_tunnel 0
  else
    echo "No saved GRE configuration for tunnel $id at $(gre_config_file "$id")." >&2
    return 1
  fi
}
# -----------------------------
# GRE Plus helpers (independent high-capacity GRE)
# -----------------------------
greplus_iface() { echo "${GREPLUS_IFACE_PREFIX}$1"; }
greplus_config_file() { echo "$GREPLUS_CONFIG_DIR/tunnel-$1.conf"; }
greplus_service_name() { echo "greplus-tunnel@$1.service"; }
greplus_key() { echo $((GREPLUS_KEY_BASE + 10#$1)); }
greplus_inner_ip_for_role() {
  local id="$1" role="$2"
  [ "$role" = "1" ] && echo "10.30.$id.1" || echo "10.30.$id.2"
}
greplus_remote_inner_ip_for_role() {
  local id="$1" role="$2"
  [ "$role" = "1" ] && echo "10.30.$id.2" || echo "10.30.$id.1"
}
greplus_collect_ids() {
  local f id
  [ -d "$GREPLUS_CONFIG_DIR" ] || return 0
  for f in "$GREPLUS_CONFIG_DIR"/tunnel-*.conf; do
    [ -e "$f" ] || continue
    id="${f##*/tunnel-}"; id="${id%.conf}"
    validate_tunnel_id "$id" && echo "$id"
  done | sort -n -u
}
valid_mtu() {
  [[ $1 =~ ^[1-9][0-9]{2,3}$ ]] && (( $1 >= 576 && $1 <= 9000 )) || { err_msg "MTU must be between 576 and 9000"; return 1; }
}
# IPv4 with keyed GRE: 20 IPv4 + 8 keyed GRE. For an outer ICMP
# probe, the ICMP/IP headers also occupy 28 bytes.
gp_ceiling() {
  local route dev n
  route="$(ip -4 route get "$REMOTE_PUBLIC_IP" from "$LOCAL_PUBLIC_IP")" || return 1
  [[ $route =~ [[:space:]]dev[[:space:]]+([^[:space:]]+) ]] || return 1
  dev=${BASH_REMATCH[1]}
  [[ $dev != greplus* && $dev != wgtun* && $dev != lo ]] || return 1
  n="$(ip -o link show dev "$dev")" || return 1
  [[ $n =~ [[:space:]]mtu[[:space:]]+([0-9]+) ]] || return 1
  n=$((BASH_REMATCH[1]-28))
  (( n >= 576 )) || return 1
  (( n <= 1472 )) || n=1472
  echo "$n"
}
gp_probe() {
  # Require two answers. A single lost packet need not reduce the MTU.
  local bind=$1 host=$2 payload=$3 result
  result="$(LC_ALL=C ping -4 -n -I "$bind" -M do -s "$payload" -c 3 -i 0.15 -W 1 -w 2 "$host" 2>/dev/null)" || :
  if [[ $result =~ ([23])[[:space:]]received ]]; then return 0; fi
  result="$(LC_ALL=C ping -4 -n -I "$bind" -M do -s "$payload" -c 3 -i 1 -W 1 -w 4 "$host" 2>&1)" || :
  [[ $result =~ ([23])[[:space:]]received ]]
}
gp_search() {
  local bind=$1 host=$2 hi=$3 overhead=$4 lo mid
  if gp_probe "$bind" "$host" "$((hi-overhead))"; then echo "$hi"; return 0; fi
  lo=1280
  if (( hi <= lo )) || ! gp_probe "$bind" "$host" "$((lo-overhead))"; then return 1; fi
  while ((hi-lo>8)); do
    mid=$(((hi+lo)/2))
    if gp_probe "$bind" "$host" "$((mid-overhead))"; then lo=$mid; else hi=$mid; fi
  done
  echo "$lo"
}
greplus_detect_mtu() {
  local cap
  cap="$(gp_ceiling)" || { echo "No usable IPv4 uplink found" >&2; return 1; }
  if command -v ping >/dev/null && gp_probe "$LOCAL_PUBLIC_IP" "$REMOTE_PUBLIC_IP" 64; then
    gp_search "$LOCAL_PUBLIC_IP" "$REMOTE_PUBLIC_IP" "$cap" 0 && return 0
  fi
  (( cap <= 1400 )) || cap=1400
  echo "Outer MTU unconfirmed. Using provisional MTU $cap. Run Update after both ends are up." >&2
  echo "$cap"
}
gp_sample() {
  local raw rc report count interval deadline
  for count in 12 4; do
    if ((count==12)); then interval=0.12; deadline=4
    else interval=1; deadline=6; fi
    rc=0
    raw="$(LC_ALL=C ping -4 -n -I "$1" -c "$count" -i "$interval" -w "$deadline" -W 1 "$2" 2>&1)" || rc=$?
    if report="$(printf '%s\n' "$raw" | LC_ALL=C awk -v total="$count" '
      /time[[:space:]]*[=<][[:space:]]*[0-9]/ {
        sub(/^.*time[[:space:]]*[=<][[:space:]]*/,"");v=$1+0
        if(n){d=v-last;j+=(d<0?-d:d)} last=v;sum+=v;n++
      }
      END{if(n<2) exit 1
        printf "RTT avg %.2f ms | mean absolute RTT change %.2f ms | replies %d/%d\n",sum/n,j/(n-1),n,total}')"; then
      printf '%s\n' "$report"; return 0
    fi
    printf 'Ping %s -> %s: fewer than two RTT samples (exit %s).\n' "$1" "$2" "$rc" >&2
    printf '%s\n' "$raw" | tail -n 8 >&2
    ((rc!=127)) || return 1
    if ((count==12)); then echo 'Retrying at one-second intervals...' >&2; fi
  done
  return 1
}
gp_diagnose() (
  local id="${1:-}" dev peer src
  validate_tunnel_id "$id" && greplus_load_config "$id" || { err_msg "Missing or invalid GRE Plus config"; return 1; }
  dev="greplus$id"; peer="${REMOTE_GREPLUS_IP:-}"; src="${LOCAL_GREPLUS_IP:-}"; src="${src%%/*}"
  validate_ipv4 "$src" && validate_ipv4 "$peer" || return 1
  echo "Read-only GRE Plus check: $dev | local $src -> peer $peer"
  ip -br -4 addr show dev "$dev" || return 1
  tc qdisc show dev "$dev" || :
  ip -4 route get "$peer" from "$src" || :
  echo 'Interface-bound echo:'
  if gp_sample "$dev" "$peer"; then return 0; fi
  echo 'Source-IP comparison (diagnostic only):'
  LC_ALL=C ping -4 -n -I "$src" -c 3 -W 2 "$peer" || :
  return 1
)
gp_queue() {
  case "$2" in
    fq_codel) tc qdisc replace dev "$1" root fq_codel limit 1024 target 5ms interval 100ms ;;
    fq) tc qdisc replace dev "$1" root fq ;;
    *) return 1 ;;
  esac
}
gp_link_values() {
  local data
  data="$(ip -o link show dev "$1")" || return 1
  [[ $data =~ [[:space:]]mtu[[:space:]]+([0-9]+) ]] || return 1
  live_mtu=${BASH_REMATCH[1]}
  [[ $data =~ [[:space:]]qlen[[:space:]]+([0-9]+) ]] || return 1
  live_len=${BASH_REMATCH[1]}
}
gp_live_update() (
  local id=$1 expected=$2 policy=$3 file ifc old len cap proposed backup q info addr live_mtu live_len saving=""
  local committed=0 link_changed=0 queue_changed=0 oldq target_len nextq dep
  file="$(greplus_config_file "$id")"; ifc="$(greplus_iface "$id")"
  [[ $(sha256sum "$file") == "$expected" ]] || { err_msg "Config changed. Select again."; return 1; }
  greplus_load_config "$id" || return 1
  validate_ipv4 "${LOCAL_PUBLIC_IP:-}" && validate_ipv4 "${REMOTE_PUBLIC_IP:-}" && validate_ipv4 "${REMOTE_GREPLUS_IP:-}" || return 1
  [[ ${ROLE:-} == 1 || ${ROLE:-} == 2 ]] || return 1
  [[ ${LOCAL_GREPLUS_IP:-} == "$(greplus_inner_ip_for_role "$id" "$ROLE")/30" && $REMOTE_GREPLUS_IP == "$(greplus_remote_inner_ip_for_role "$id" "$ROLE")" ]] || { err_msg "Nonstandard inner addresses. No changes."; return 1; }
  tunnel_iface_is_up "$ifc" && gp_link_values "$ifc" || { err_msg "Live update needs an UP interface."; return 1; }
  old=$live_mtu; len=$live_len
  info="$(ip -d -o link show dev "$ifc")" || return 1
  addr="$(ip -4 -o addr show dev "$ifc")" || return 1
  [[ " $info " == *" gre "* && " $info " == *" local $LOCAL_PUBLIC_IP "* && " $info " == *" remote $REMOTE_PUBLIC_IP "* && " $addr " == *" inet $LOCAL_GREPLUS_IP "* ]] || { err_msg "Saved and live addresses differ. No changes."; return 1; }
  q="$(tc qdisc show dev "$ifc")" || return 1
  [[ $q =~ ^qdisc[[:space:]]+([^[:space:]]+) ]] || return 1
  oldq=${BASH_REMATCH[1]}; nextq=$oldq; target_len=$len
  case "$policy:$oldq" in
    latency:fq) nextq=fq_codel; target_len=1024 ;;
    throughput:fq_codel) nextq=fq; target_len=10000 ;;
    latency:fq_codel|throughput:fq|keep:fq|keep:fq_codel) ;;
    *) err_msg "Unsupported custom queue. No changes."; return 1 ;;
  esac
  [[ $q =~ [[:space:]](0|[89a-fA-F][[:xdigit:]]{3}):[[:space:]]root([[:space:]]|$) ]] || { err_msg "Custom queue handle. No changes."; return 1; }
  if [[ $nextq != "$oldq" ]]; then
    echo "Current: $q"
    echo "Switching resets queue parameters to profile defaults."
  fi
  echo "Before ($ifc, MTU $old, $oldq)"
  gp_sample "$ifc" "$REMOTE_GREPLUS_IP" || { err_msg "Cannot confirm inner ping. Keeping existing settings. Run --diagnose-greplus $id"; return 1; }
  cap="$(gp_ceiling)" || return 1
  if ((cap>old)) && ! gp_probe "$LOCAL_PUBLIC_IP" "$REMOTE_PUBLIC_IP" "$cap"; then cap=$old; fi
  proposed=$cap
  if ((proposed<=old)); then
    proposed="$(gp_search "$ifc" "$REMOTE_GREPLUS_IP" "$proposed" 28)" || { err_msg "MTU not confirmed"; return 1; }
  fi
  backup="$(mktemp "$GREPLUS_CONFIG_DIR/.before-$id.XXXXXXXX")" || return 1
  cp -p "$file" "$backup" || return 1
  echo "Saved settings: $backup"
  gp_restore() {
    ((committed==0)) || return 0
    warn_msg "Update did not pass. Restoring previous settings."
    if ((link_changed)); then ip link set dev "$ifc" mtu "$old" txqueuelen "$len" || err_msg "Check live MTU and queue length"; fi
    if ((queue_changed)); then gp_queue "$ifc" "$oldq" || err_msg "Check root queue"; fi
    if [[ -n ${saving:-} ]]; then cp -p "$backup" "$file" || err_msg "Restore $backup manually"; fi
  }
  trap gp_restore EXIT
  trap 'exit 1' HUP TERM INT
  if ((proposed>old)); then
    link_changed=1
    ip link set dev "$ifc" mtu "$proposed" || return 1
    if ! gp_probe "$ifc" "$REMOTE_GREPLUS_IP" "$((proposed-28))"; then
      ip link set dev "$ifc" mtu "$old" || return 1
      proposed="$(gp_search "$ifc" "$REMOTE_GREPLUS_IP" "$old" 28)" || return 1
    fi
  fi
  if ((proposed<old)); then
    for dep in $(wg_collect_ids); do
      if wg_uses_transport_tunnel "$dep" greplus "$id" && (wg_load_meta "$dep" && (( ${WG_MTU:-1420}+60 > proposed ))); then
        err_msg "Would exceed parent MTU for wgtun$dep. No change."; return 1
      fi
    done
  fi
  if ((proposed!=old || target_len!=len)); then
    link_changed=1
    ip link set dev "$ifc" mtu "$proposed" txqueuelen "$target_len" || return 1
  fi
  if [[ $nextq != "$oldq" ]]; then
    gp_queue "$ifc" "$nextq" || return 1
    queue_changed=1
  fi
  gp_link_values "$ifc" && [[ $live_mtu == "$proposed" && $live_len == "$target_len" ]] || return 1
  [[ $(tc qdisc show dev "$ifc") == "qdisc $nextq "* ]] || return 1
  gp_probe "$ifc" "$REMOTE_GREPLUS_IP" "$((proposed-28))" || return 1
  echo "After ($ifc, MTU $proposed, $nextq)"
  gp_sample "$ifc" "$REMOTE_GREPLUS_IP" || return 1
  [[ $(sha256sum "$file") == "$expected" ]] || return 1
  GREPLUS_MTU=$proposed; GREPLUS_MANUAL_MTU=auto; GREPLUS_TXQUEUELEN=$target_len
  GREPLUS_QUEUE=$nextq; GREPLUS_VERIFIED=1
  saving=1
  greplus_save_config || return 1
  committed=1
  ok_msg "$ifc updated in place. No service restart."
)
greplus_save_config() {
  local file temporary
  mkdir -p "$GREPLUS_CONFIG_DIR" || return 1
  file="$(greplus_config_file "$TUNNEL_ID")"
  temporary="$(mktemp "$GREPLUS_CONFIG_DIR/.config.XXXXXX")" || return 1
  {
    write_var TUNNEL_TYPE "greplus"
    write_var TUNNEL_ID "$TUNNEL_ID"
    write_var ROLE "$ROLE"
    write_var LOCAL_PUBLIC_IP "$LOCAL_PUBLIC_IP"
    write_var REMOTE_PUBLIC_IP "$REMOTE_PUBLIC_IP"
    write_var LOCAL_GREPLUS_IP "$LOCAL_GREPLUS_IP"
    write_var REMOTE_GREPLUS_IP "$REMOTE_GREPLUS_IP"
    write_var GREPLUS_QUEUE "${GREPLUS_QUEUE:-fq}"
    write_var GREPLUS_VERIFIED "${GREPLUS_VERIFIED:-0}"
    write_var GREPLUS_MTU "$GREPLUS_MTU"
    write_var GREPLUS_MANUAL_MTU "${GREPLUS_MANUAL_MTU:-auto}"
    write_var GREPLUS_TUN_KEY "$GREPLUS_TUN_KEY"
    write_var GREPLUS_TXQUEUELEN "$GREPLUS_TXQUEUELEN"
  } > "$temporary" || { rm -f "$temporary"; return 1; }
  chmod 600 "$temporary" || { rm -f "$temporary"; return 1; }
  mv -f "$temporary" "$file" || return 1
  echo "Saved GRE Plus tunnel $TUNNEL_ID configuration to $file"
}
legacy_moi() { grep -qx 'GP_MODE=moi' "$(greplus_config_file "$1")" 2>/dev/null; }
greplus_load_config() {
  if legacy_moi "$1"; then return 1; fi
  local id="$1" file
  validate_tunnel_id "$id" || return 1
  GREPLUS_MANUAL_MTU=auto; GREPLUS_QUEUE=fq; GREPLUS_VERIFIED=0
  file="$(greplus_config_file "$id")"
  [ -f "$file" ] || return 1
  unset TUNNEL_TYPE TUNNEL_ID ROLE LOCAL_PUBLIC_IP REMOTE_PUBLIC_IP LOCAL_GREPLUS_IP REMOTE_GREPLUS_IP GREPLUS_MTU GREPLUS_TUN_KEY GREPLUS_TXQUEUELEN
  # shellcheck disable=SC1090
  load_values "$file" || return 1
  [ "${TUNNEL_TYPE:-}" = "greplus" ] || return 1
  TUNNEL_ID="$id"
  GREPLUS_TUN_KEY="$(greplus_key "$id")"
  GREPLUS_MTU="${GREPLUS_MTU:-$GREPLUS_FALLBACK_MTU}"
  GREPLUS_TXQUEUELEN="${GREPLUS_TXQUEUELEN:-$GREPLUS_DEFAULT_TXQUEUELEN}"
}
greplus_apply_firewall() (
  local id="$1" ifc
  greplus_load_config "$id" || return 1
  ifc="$(greplus_iface "$id")"
  enable_ip_forward && link_rules "$ifc" "$REMOTE_GREPLUS_IP"
)
greplus_remove_firewall() { fw_remove "$(greplus_iface "$1")"; }
greplus_create_tunnel() {
  local interactive="${1:-0}" ifc
  validate_tunnel_id "${TUNNEL_ID:-}" || { err_msg "Invalid GRE Plus tunnel number."; return 1; }
  ifc="$(greplus_iface "$TUNNEL_ID")"
  GREPLUS_TUN_KEY="$(greplus_key "$TUNNEL_ID")"
  if [ "$ROLE" = "1" ]; then
    LOCAL_GREPLUS_IP="10.30.$TUNNEL_ID.1/30"
    REMOTE_GREPLUS_IP="10.30.$TUNNEL_ID.2"
  else
    LOCAL_GREPLUS_IP="10.30.$TUNNEL_ID.2/30"
    REMOTE_GREPLUS_IP="10.30.$TUNNEL_ID.1"
  fi
  local_ipv4_is_assigned "$LOCAL_PUBLIC_IP" || { err_msg "Selected local IP is not assigned: $LOCAL_PUBLIC_IP"; return 1; }
  if [[ $interactive == 0 && ${GREPLUS_VERIFIED:-0} == 1 ]]; then
    local upper
    upper="$(gp_ceiling)" || return 1
    if ((GREPLUS_MTU>upper)); then GREPLUS_MTU=$upper; GREPLUS_VERIFIED=0; fi
  elif [[ ${GREPLUS_MANUAL_MTU:-auto} == auto ]]; then
    GREPLUS_MTU="$(greplus_detect_mtu "$REMOTE_PUBLIC_IP")" || return 1
  else GREPLUS_MTU="$GREPLUS_MANUAL_MTU"; fi
  valid_mtu "$GREPLUS_MTU" || return 1
  GREPLUS_TXQUEUELEN="${GREPLUS_TXQUEUELEN:-$GREPLUS_DEFAULT_TXQUEUELEN}"
  ensure_public_endpoint_route "$REMOTE_PUBLIC_IP" "$LOCAL_PUBLIC_IP"
  modprobe gre >/dev/null 2>&1 || true
  modprobe ip_gre >/dev/null 2>&1 || true
  ip link set "$ifc" down 2>/dev/null || true
  ip tunnel del "$ifc" 2>/dev/null || true
  if ! ip tunnel add "$ifc" mode gre local "$LOCAL_PUBLIC_IP" remote "$REMOTE_PUBLIC_IP" key "$GREPLUS_TUN_KEY" ttl 64 tos inherit; then
    err_msg "Failed to create $ifc. Check whether protocol 47/GRE is supported and the tuple is unique."
    return 1
  fi
  ip addr replace "$LOCAL_GREPLUS_IP" dev "$ifc" || { ip tunnel del "$ifc" 2>/dev/null || true; return 1; }
  ip link set "$ifc" mtu "$GREPLUS_MTU" txqueuelen "$GREPLUS_TXQUEUELEN" up || { ip tunnel del "$ifc" 2>/dev/null || true; return 1; }
  apply_tunnel_sysctls "$ifc" || return 1
  local qdisc=unchanged
  if gp_queue "$ifc" "${GREPLUS_QUEUE:-fq}"; then qdisc="${GREPLUS_QUEUE:-fq}"
  elif gp_queue "$ifc" fq; then qdisc=fq; GREPLUS_QUEUE=fq; warn_msg "Using fq fallback"
  else warn_msg "Could not set queue. Check tc."; fi
  greplus_save_config || return 1
  greplus_apply_firewall "$TUNNEL_ID" || return 1
  if [ "$interactive" -eq 1 ]; then greplus_install_service "$TUNNEL_ID" || return 1; fi
  ok_msg "GRE Plus tunnel created: $ifc"
  echo "Local/remote inner IP: $LOCAL_GREPLUS_IP -> $REMOTE_GREPLUS_IP"
  echo "MTU / TX queue / qdisc: $GREPLUS_MTU / $GREPLUS_TXQUEUELEN / $qdisc"
  echo "GRE key: $GREPLUS_TUN_KEY (separate namespace; this is not encryption)"
}
greplus_write_service_template() {
  cat > "$GREPLUS_SERVICE_TEMPLATE" <<EOF_GREPLUS_SERVICE
[Unit]
Description=GRE Plus Tunnel %i High-Capacity Self-Healing Service
After=network-online.target
Wants=network-online.target
StartLimitIntervalSec=0
[Service]
Type=simple
ExecStart=/bin/bash $INSTALL_BIN --service supervise-greplus %i
Restart=on-failure
RestartSec=2
TimeoutStopSec=10
LimitNOFILE=262144
StandardOutput=append:$DIAG_SERVICE_LOG
StandardError=append:$DIAG_SERVICE_LOG
[Install]
WantedBy=multi-user.target
EOF_GREPLUS_SERVICE
}
greplus_install_service() {
  local id="$1"
  install_manager_binary || return 1
  diagnostic_prepare_logs || true
  greplus_write_service_template || return 1
  install_health_monitor || return 1
  systemctl daemon-reload || return 1
  systemctl enable "$(greplus_service_name "$id")" >/dev/null || return 1
  systemctl restart "$(greplus_service_name "$id")"
}
greplus_supervisor() {
  local next_fw=0
  local id="$1" ifc target failures=0
  validate_tunnel_id "$id" || return 1
  trap 'exit 0' TERM INT HUP
  while true; do
    if maintenance_is_active; then
      sleep "$GRE_SUPERVISOR_INTERVAL" & wait $! || true
      continue
    fi
    greplus_load_config "$id" || return 1
    ifc="greplus$id"; target="$REMOTE_GREPLUS_IP"
    if ((SECONDS >= next_fw)); then
      next_fw=$((SECONDS+60))
      if ! iptables -w 3 -C INPUT -p gre -s "$REMOTE_PUBLIC_IP" -d "$LOCAL_PUBLIC_IP" -m comment --comment "gretun-link-$ifc" -j ACCEPT 2>/dev/null; then
        greplus_apply_firewall "$id" || diagnostic_event WARN "$ifc" "Firewall repair failed"
      fi
    fi
    if ! tunnel_iface_is_up "$ifc"; then
      if [ "$AUTO_REPAIR_MISSING_INTERFACE" -eq 1 ]; then
        diagnostic_event "ERROR" "greplus-$id" "interface $ifc is missing/down; recreating tunnel"
        diagnostic_capture "greplus" "$id" "$ifc" "$(greplus_service_name "$id")" "$target" "interface missing or down"
        if greplus_create_tunnel 0; then
          diagnostic_event "RESTART" "greplus-$id" "tunnel recreation succeeded after interface disappeared"
          failures=0
          restart_wg_dependents_for_transport greplus "$id"
        else
          diagnostic_event "ERROR" "greplus-$id" "tunnel recreation FAILED after interface disappeared"
        fi
      else
        diagnostic_event "ERROR" "greplus-$id" "interface $ifc is missing/down; automatic repair is disabled"
      fi
    elif ping -4 -n -I "$ifc" -c 1 -W 2 "$target" >/dev/null 2>&1 || transport_has_recent_wg_handshake greplus "$id"; then
      if [ "$failures" -gt 0 ]; then
        diagnostic_event "RECOVERED" "greplus-$id" "inner ping recovered after $failures failed probe(s); tunnel was not recreated"
      fi
      failures=0
    else
      failures=$((failures + 1))
      # ICMP can be dropped/throttled while GRE traffic itself is still healthy.
      # Never destroy a live GRE Plus interface only because ping missed a few times.
      if [ "$failures" -le "$GRE_SUPERVISOR_FAIL_LIMIT" ] || [ $((failures % 30)) -eq 0 ]; then
        diagnostic_event "WARN" "greplus-$id" "inner ping failed ($failures), target=$target; live tunnel left untouched"
      fi
      if [ "$AUTO_REPAIR_ON_PROBE_FAILURE" -eq 1 ] && [ "$failures" -ge "$GRE_SUPERVISOR_FAIL_LIMIT" ]; then
        diagnostic_capture "greplus" "$id" "$ifc" "$(greplus_service_name "$id")" "$target" "$failures consecutive ping failures"
        if greplus_create_tunnel 0; then
          diagnostic_event "RESTART" "greplus-$id" "tunnel recreation succeeded after $failures failed probes"
          restart_wg_dependents_for_transport greplus "$id"
        else
          diagnostic_event "ERROR" "greplus-$id" "tunnel recreation FAILED after $failures failed probes"
        fi
        failures=0
      elif [ "$failures" -eq "$GRE_SUPERVISOR_FAIL_LIMIT" ]; then
        diagnostic_event "INFO" "greplus-$id" "probe threshold reached, but auto-recreate-on-probe-failure is disabled"
      fi
    fi
    sleep "$GRE_SUPERVISOR_INTERVAL" & wait $! || true
  done
}
greplus_menu_config_tunnel() {
  local GREPLUS_MANUAL_MTU=auto GREPLUS_TXQUEUELEN=1024 GREPLUS_QUEUE=fq_codel GREPLUS_VERIFIED=0
  local GREPLUS_MTU="" GREPLUS_TUN_KEY=""
  prompt_role || return $?
  echo "Interface: greplus$TUNNEL_ID | MTU: auto | Queue: fq_codel"
  prompt_local_tunnel_ip "$(detect_local_public_ip || true)" "LOCAL public IPv4" || return $?
  prompt_remote_public_ip "" || return $?
  run_maintenance_action safe_gre_edit greplus
}
greplus_remove_one_tunnel() {
  local id="$1" ifc
  ifc="$(greplus_iface "$id")"
  [[ -f $(greplus_config_file "$id") ]] || { err_msg "Refusing unmanaged $ifc"; return 1; }
  systemctl disable --now "$(greplus_service_name "$id")" >/dev/null 2>&1 || true
  greplus_remove_firewall "$id" || return 1
  ip link set "$ifc" down 2>/dev/null || true
  ip tunnel del "$ifc" 2>/dev/null || ip link delete "$ifc" 2>/dev/null || true
  rm -f "$(greplus_config_file "$id")"
  systemctl daemon-reload >/dev/null 2>&1 || true
  ok_msg "GRE Plus tunnel $id removed."
}
# -----------------------------
# WireGuard helpers
# -----------------------------
wg_iface_name() {
  echo "${WG_IFACE_PREFIX}$1"
}
wg_meta_file() {
  echo "$WG_META_DIR/tunnel-$1.conf"
}
wg_config_file() {
  echo "$WG_CONFIG_DIR/$(wg_iface_name "$1").conf"
}
wg_private_key_file() {
  echo "$WG_KEY_DIR/tunnel-$1.private"
}
wg_public_key_file() {
  echo "$WG_KEY_DIR/tunnel-$1.public"
}
wg_default_port() {
  local id="$1"
  echo $((51800 + 10#$id))
}
wg_transport_iface() {
  local id="$1"
  echo "gre$id"
}
wg_default_public_endpoint_ip() {
  printf '%s' "${REMOTE_PUBLIC_IP:-}"
}
wg_auto_endpoint_ip() {
  case "${WG_ENDPOINT_MODE:-public}" in
    gre|greplus) printf '%s' "${WG_ENDPOINT_IP:-}" ;;
    *) wg_default_public_endpoint_ip ;;
  esac
}
wg_service_name() {
  echo "wg-quick@$(wg_iface_name "$1").service"
}
normalize_wg_public_key() {
  local key="${1:-}"
  # Accept either the raw key or a copied config line like: PublicKey = xxx=
  key="$(printf '%s' "$key" | sed -E 's/^[[:space:]]*[Pp]ublic[Kk]ey[[:space:]]*=[[:space:]]*//; s/[[:space:]]*$//')"
  # WireGuard keys never contain whitespace; remove accidental pasted spaces, tabs, or CR/LF.
  key="$(printf '%s' "$key" | tr -d '[:space:]')"
  printf '%s' "$key"
}
validate_wg_public_key() {
  local key
  key="$(normalize_wg_public_key "${1:-}")"
  # WireGuard public keys are 44-character base64 strings that normally end with '='.
  [[ "$key" =~ ^[A-Za-z0-9+/]{43}=$ ]]
}
wg_print_service_failure() {
  local id="$1"
  local svc
  svc="$(wg_service_name "$id")"
  echo "WireGuard service failed to start: $svc" >&2
  echo "Useful debug commands:" >&2
  echo "  systemctl status $svc --no-pager -l" >&2
  echo "  journalctl -xeu $svc --no-pager" >&2
  echo >&2
  if command -v systemctl >/dev/null 2>&1; then
    systemctl status "$svc" --no-pager -l 2>/dev/null || true
    journalctl -u "$svc" -n 25 --no-pager -o cat 2>/dev/null || true
  fi
}
wg_print_ip_plan() {
  local id="$1"
  local port
  port="$(wg_default_port "$id")"
  echo "WireGuard tunnel $id plan:"
  echo "  Interface       : $(wg_iface_name "$id")"
  echo "  WG config file  : $(wg_config_file "$id")"
  echo "  Meta file       : $(wg_meta_file "$id")"
  echo "  Service         : $(wg_service_name "$id")"
  echo "  Default UDP port: $port (auto-increments if busy)"
  echo "  Iran role IP    : 10.20.$id.1/30"
  echo "  Kharej role IP  : 10.20.$id.2/30"
  echo "  Transport       : active gre$id (10.10.$id.x) or greplus$id (10.30.$id.x)"
  echo
  echo "Normal GRE uses 10.10.N.x, WireGuard uses 10.20.N.x, and GRE Plus uses 10.30.N.x."
}
wg_ensure_tools() {
  if command -v wg >/dev/null 2>&1 && command -v wg-quick >/dev/null 2>&1; then
    return 0
  fi
  echo "WireGuard tools are not installed. Installing automatically..."
  if command -v apt-get >/dev/null 2>&1; then
    apt-get update
    DEBIAN_FRONTEND=noninteractive apt-get install -y wireguard wireguard-tools iproute2 iptables
  elif command -v dnf >/dev/null 2>&1; then
    dnf install -y wireguard-tools iproute iptables
  elif command -v yum >/dev/null 2>&1; then
    yum install -y wireguard-tools iproute iptables
  else
    echo "No supported package manager found. Install WireGuard manually and run the script again." >&2
    return 1
  fi
  command -v wg >/dev/null 2>&1 && command -v wg-quick >/dev/null 2>&1
}
wg_generate_keys() {
  local id="$1" private public tmp_private derived tmp_public
  mkdir -p "$WG_KEY_DIR" || return 1
  chmod 700 "$WG_META_DIR" "$WG_KEY_DIR" 2>/dev/null || true
  private="$(wg_private_key_file "$id")"; public="$(wg_public_key_file "$id")"
  if [ ! -s "$private" ]; then
    tmp_private="$(mktemp "$WG_KEY_DIR/.private.XXXXXX")" || return 1
    if ! wg genkey > "$tmp_private"; then rm -f "$tmp_private"; return 1; fi
    if ! derived="$(wg pubkey < "$tmp_private")" || ! validate_wg_public_key "$derived"; then
      rm -f "$tmp_private"; err_msg "WireGuard key generation failed."; return 1
    fi
    chmod 600 "$tmp_private" || { rm -f "$tmp_private"; return 1; }
    mv -f "$tmp_private" "$private" || return 1
    echo "Generated new WireGuard private key for tunnel $id."
  else
    if ! derived="$(wg pubkey < "$private")" || ! validate_wg_public_key "$derived"; then
      err_msg "Saved WireGuard private key is invalid. It was preserved; repair the key file first."
      return 1
    fi
  fi
  # Always derive the public key from the private key; stale public files break handshakes.
  tmp_public="$(mktemp "$WG_KEY_DIR/.public.XXXXXX")" || return 1
  printf '%s\n' "$derived" > "$tmp_public" || { rm -f "$tmp_public"; return 1; }
  chmod 644 "$tmp_public" || { rm -f "$tmp_public"; return 1; }
  mv -f "$tmp_public" "$public" || return 1
  chmod 600 "$private" || return 1
}
wg_save_meta() {
  if ! validate_tunnel_id "${TUNNEL_ID:-}"; then
    echo "Cannot save WireGuard meta: invalid tunnel number" >&2
    return 1
  fi
  mkdir -p "$WG_META_DIR" || return 1
  chmod 700 "$WG_META_DIR" 2>/dev/null || true
  local file temporary
  file="$(wg_meta_file "$TUNNEL_ID")"
  temporary="$(mktemp "$WG_META_DIR/.meta.XXXXXX")" || return 1
  {
    write_var TUNNEL_TYPE "wireguard"
    write_var TUNNEL_ID "$TUNNEL_ID"
    write_var WG_IFACE "$WG_IFACE"
    write_var ROLE "$ROLE"
    write_var SERVER_ROLE "${SERVER_ROLE:-}"
    write_var LOCAL_PUBLIC_IP "$LOCAL_PUBLIC_IP"
    write_var REMOTE_PUBLIC_IP "$REMOTE_PUBLIC_IP"
    write_var LOCAL_WG_IP "$LOCAL_WG_IP"
    write_var REMOTE_WG_IP "$REMOTE_WG_IP"
    write_var LOCAL_WG_PORT "$LOCAL_WG_PORT"
    write_var REMOTE_WG_PORT "$REMOTE_WG_PORT"
    write_var WG_REMOTE_PORT_CONFIRMED "${WG_REMOTE_PORT_CONFIRMED:-0}"
    write_var WG_ENDPOINT_MODE "${WG_ENDPOINT_MODE:-public}"
    write_var WG_ENDPOINT_IP "${WG_ENDPOINT_IP:-${REMOTE_PUBLIC_IP:-}}"
    write_var WG_TRANSPORT_IFACE "${WG_TRANSPORT_IFACE:-}"
    write_var WG_MTU "${WG_MTU:-1420}"
    write_var REMOTE_WG_PUBLIC_KEY "$REMOTE_WG_PUBLIC_KEY"
    write_var WG_PENDING "${WG_PENDING:-0}"
    write_var EXTRA_ALLOWED_IPS "$EXTRA_ALLOWED_IPS"
    write_var WG_CONFIG_FILE "$(wg_config_file "$TUNNEL_ID")"
    write_var WG_PRIVATE_KEY_FILE "$(wg_private_key_file "$TUNNEL_ID")"
    write_var WG_PUBLIC_KEY_FILE "$(wg_public_key_file "$TUNNEL_ID")"
  } > "$temporary" || { rm -f "$temporary"; return 1; }
  chmod 600 "$temporary" || { rm -f "$temporary"; return 1; }
  mv -f "$temporary" "$file" || return 1
  echo "Saved WireGuard tunnel $TUNNEL_ID metadata to $file"
}
wg_load_meta() {
  local id="${1:-${TUNNEL_ID:-}}"
  if ! validate_tunnel_id "$id"; then
    return 1
  fi
  local file
  file="$(wg_meta_file "$id")"
  if [ -f "$file" ]; then
    # Optional transport fields in older files must not inherit another tunnel's state.
    unset TUNNEL_TYPE TUNNEL_ID WG_IFACE ROLE SERVER_ROLE LOCAL_PUBLIC_IP REMOTE_PUBLIC_IP
    unset LOCAL_WG_IP REMOTE_WG_IP LOCAL_WG_PORT REMOTE_WG_PORT WG_REMOTE_PORT_CONFIRMED WG_ENDPOINT_MODE WG_ENDPOINT_IP
    unset WG_TRANSPORT_IFACE WG_MTU REMOTE_WG_PUBLIC_KEY WG_PENDING EXTRA_ALLOWED_IPS
    # shellcheck disable=SC1090
    load_values "$file" || return 1
    TUNNEL_ID="$id"
    WG_IFACE="$(wg_iface_name "$id")"
    LOCAL_WG_PORT="${LOCAL_WG_PORT:-$(wg_default_port "$id")}"
    REMOTE_WG_PORT="${REMOTE_WG_PORT:-$(wg_default_port "$id")}"
    WG_REMOTE_PORT_CONFIRMED="${WG_REMOTE_PORT_CONFIRMED:-0}"
    REMOTE_WG_PUBLIC_KEY="${REMOTE_WG_PUBLIC_KEY:-}"
    EXTRA_ALLOWED_IPS="${EXTRA_ALLOWED_IPS:-}"
    WG_ENDPOINT_MODE="${WG_ENDPOINT_MODE:-public}"
    WG_ENDPOINT_IP="${WG_ENDPOINT_IP:-${REMOTE_PUBLIC_IP:-}}"
    case "$WG_ENDPOINT_MODE" in
      gre) WG_TRANSPORT_IFACE="${WG_TRANSPORT_IFACE:-$(gre_iface "$id")}" ;;
      greplus) WG_TRANSPORT_IFACE="${WG_TRANSPORT_IFACE:-$(greplus_iface "$id")}" ;;
      *) WG_TRANSPORT_IFACE="" ;;
    esac
    return 0
  fi
  return 1
}
wg_collect_ids() {
  {
    if [ -d "$WG_META_DIR" ]; then
      local f id
      for f in "$WG_META_DIR"/tunnel-*.conf; do
        [ -e "$f" ] || continue
        id="${f##*/tunnel-}"
        id="${id%.conf}"
        validate_tunnel_id "$id" && echo "$id"
      done
    fi
    if [ -d "$WG_CONFIG_DIR" ]; then
      local cf base id2
      for cf in "$WG_CONFIG_DIR"/${WG_IFACE_PREFIX}*.conf; do
        [ -e "$cf" ] || continue
        base="${cf##*/}"
        base="${base%.conf}"
        id2="${base#$WG_IFACE_PREFIX}"
        validate_tunnel_id "$id2" && echo "$id2"
      done
    fi
    ip -o link show 2>/dev/null | awk -F': ' '{print $2}' | cut -d'@' -f1 | grep -E "^${WG_IFACE_PREFIX}[0-9]+$" | sed "s/^${WG_IFACE_PREFIX}//" | awk '$1 >= 1 && $1 <= 254' || true
  } | sort -n -u
}
wg_write_config() {
  local id="$1" temporary
  local private_file conf allowed_ips private_key endpoint_ip endpoint_mode_note mtu_value endpoint_line=""
  private_file="$(wg_private_key_file "$id")"
  conf="$(wg_config_file "$id")"
  private_key="$(cat "$private_file")" || return 1
  allowed_ips="${REMOTE_WG_IP%%/*}/32"
  endpoint_ip="$(wg_auto_endpoint_ip)"
  endpoint_mode_note="${WG_ENDPOINT_MODE:-public}"
  mtu_value="${WG_MTU:-1420}"
  case "$endpoint_mode_note" in
    gre|greplus) mtu_value="${WG_MTU:-1280}" ;;
  esac
  if [ -z "$endpoint_ip" ]; then
    echo "WireGuard endpoint IP is empty. Cannot write config." >&2
    return 1
  fi
  endpoint_line="Endpoint = $endpoint_ip:$REMOTE_WG_PORT"
  if [ -n "${EXTRA_ALLOWED_IPS:-}" ]; then
    allowed_ips="$allowed_ips, $EXTRA_ALLOWED_IPS"
  fi
  mkdir -p "$WG_CONFIG_DIR" || return 1
  chmod 700 "$WG_CONFIG_DIR" 2>/dev/null || true
  temporary="$(mktemp "$WG_CONFIG_DIR/.wg.XXXXXX")" || return 1
  if ! cat > "$temporary" <<EOF_CONF
[Interface]
PrivateKey = $private_key
Address = $LOCAL_WG_IP
ListenPort = $LOCAL_WG_PORT
MTU = $mtu_value
[Peer]
PublicKey = $REMOTE_WG_PUBLIC_KEY
$endpoint_line
AllowedIPs = $allowed_ips
PersistentKeepalive = 25
EOF_CONF
  then rm -f "$temporary"; return 1; fi
  chmod 600 "$temporary" || { rm -f "$temporary"; return 1; }
  mv -f "$temporary" "$conf" || return 1
  echo "WireGuard config written: $conf"
  echo "WireGuard endpoint mode: $endpoint_mode_note -> $endpoint_ip:$REMOTE_WG_PORT"
  echo "WireGuard MTU: $mtu_value"
}
wg_create_tunnel() {
  local interactive=${1:-0}
  if ! validate_tunnel_id "${TUNNEL_ID:-}"; then
    echo "Invalid tunnel number. Use 1 to 254." >&2
    return 1
  fi
  wg_ensure_tools || return 1
  WG_IFACE="$(wg_iface_name "$TUNNEL_ID")"
  LOCAL_PUBLIC_IP="${LOCAL_PUBLIC_IP:-$(detect_local_public_ip)}"
  if [ -z "${LOCAL_PUBLIC_IP:-}" ]; then
    echo "Failed to detect local public IPv4" >&2
    return 1
  fi
  if [ "$ROLE" == "1" ]; then
    SERVER_ROLE="IRAN"
    LOCAL_WG_IP="10.20.$TUNNEL_ID.1/30"
    REMOTE_WG_IP="10.20.$TUNNEL_ID.2"
  else
    SERVER_ROLE="KHAREJ"
    LOCAL_WG_IP="10.20.$TUNNEL_ID.2/30"
    REMOTE_WG_IP="10.20.$TUNNEL_ID.1"
  fi
  LOCAL_WG_PORT="${LOCAL_WG_PORT:-$(wg_default_port "$TUNNEL_ID")}"
  REMOTE_WG_PORT="${REMOTE_WG_PORT:-$LOCAL_WG_PORT}"
  WG_ENDPOINT_MODE="${WG_ENDPOINT_MODE:-public}"
  WG_ENDPOINT_IP="${WG_ENDPOINT_IP:-${REMOTE_PUBLIC_IP:-}}"
  WG_TRANSPORT_IFACE="${WG_TRANSPORT_IFACE:-}"
  if [ -z "${WG_MTU:-}" ]; then
    case "$WG_ENDPOINT_MODE" in
      gre|greplus) WG_MTU="$(wg_mtu_for_gre "$TUNNEL_ID")" ;;
      *) WG_MTU="1420" ;;
    esac
  fi
  EXTRA_ALLOWED_IPS="${EXTRA_ALLOWED_IPS:-}"
  REMOTE_WG_PUBLIC_KEY="$(normalize_wg_public_key "${REMOTE_WG_PUBLIC_KEY:-}")"
  WG_PENDING=0
  wg_generate_keys "$TUNNEL_ID" || return 1
  local local_pub
  local_pub="$(cat "$(wg_public_key_file "$TUNNEL_ID")")"
  echo "[*] Local server public IP: $LOCAL_PUBLIC_IP"
  echo "[*] Tunnel type: WireGuard"
  echo "[*] Tunnel number: $TUNNEL_ID"
  echo "[*] Interface: $WG_IFACE"
  echo "[*] Server role: $SERVER_ROLE"
  echo "[*] Local WireGuard IP: $LOCAL_WG_IP"
  echo "[*] Remote WireGuard IP: $REMOTE_WG_IP"
  echo "[*] Local UDP ListenPort: $LOCAL_WG_PORT"
  echo "[*] WireGuard endpoint mode: ${WG_ENDPOINT_MODE:-public}"
  echo "[*] WireGuard endpoint: ${WG_ENDPOINT_IP:-${REMOTE_PUBLIC_IP:-UNKNOWN}}:$REMOTE_WG_PORT"
  echo "[*] WireGuard MTU: ${WG_MTU:-1420}"
  if [[ "${WG_ENDPOINT_MODE:-public}" == gre || "${WG_ENDPOINT_MODE:-public}" == greplus ]]; then
    echo "[*] WireGuard transport: inside GRE interface ${WG_TRANSPORT_IFACE:-gre$TUNNEL_ID}"
  fi
  echo
  echo "Your LOCAL WireGuard public key for tunnel $TUNNEL_ID:"
  echo "$local_pub"
  echo
  if [ "$interactive" -eq 1 ] && [ -z "$REMOTE_WG_PUBLIC_KEY" ]; then
    echo "Paste the OTHER server public key here."
    echo "If you do not have it yet, press Enter; this tunnel will be saved as pending."
    ui_read "REMOTE WireGuard public key (00=menu): " REMOTE_WG_PUBLIC_KEY
    if is_main_menu_token "$REMOTE_WG_PUBLIC_KEY"; then return_main_msg; return 99; fi
    REMOTE_WG_PUBLIC_KEY="$(normalize_wg_public_key "$REMOTE_WG_PUBLIC_KEY")"
    echo
  fi
  if [ -z "$REMOTE_WG_PUBLIC_KEY" ]; then
    WG_PENDING=1
    wg_safe_cleanup_runtime "$TUNNEL_ID" || return 1
    command -v systemctl >/dev/null 2>&1 && systemctl disable "$(wg_service_name "$TUNNEL_ID")" >/dev/null 2>&1 || true
    echo "Remote public key is empty."
    echo "Saved as PENDING. Nothing will be started yet, so ping will not work until you add the peer key."
    wg_save_meta || return 1
    echo
    echo "Next step on the OTHER server: create the same WireGuard tunnel number and copy its public key."
    echo "Then run this script again on this server with the same tunnel number and paste that peer key."
    echo "Local public key file: $(wg_public_key_file "$TUNNEL_ID")"
    return 0
  fi
  if ! validate_wg_public_key "$REMOTE_WG_PUBLIC_KEY"; then
    WG_PENDING=1
    echo "The remote public key you entered is not valid after cleanup." >&2
    echo "Detected length: ${#REMOTE_WG_PUBLIC_KEY}. Expected: 44 characters, ending with '='." >&2
    echo "Saved as PENDING. Paste only the peer public key, or a line like: PublicKey = xxxxx=" >&2
    REMOTE_WG_PUBLIC_KEY=""
    wg_save_meta || return 1
    return 0
  fi
  if [ "$REMOTE_WG_PUBLIC_KEY" = "$local_pub" ]; then
    WG_PENDING=1
    echo "You pasted this server's own public key, not the OTHER server public key." >&2
    echo "Saved as PENDING. Run the script on the other server and paste its public key here." >&2
    REMOTE_WG_PUBLIC_KEY=""
    wg_save_meta || return 1
    return 0
  fi
  wg_commit_and_start "$TUNNEL_ID" || return 1
  echo "[OK] WireGuard tunnel created and started as $WG_IFACE"
  echo "Local WG IP : $LOCAL_WG_IP"
  echo "Remote WG IP: $REMOTE_WG_IP"
  echo
  echo "After both sides are started, test:"
  echo "  ping $REMOTE_WG_IP"
}
wg_start_runtime() {
  local id="$1" ifc
  ifc="$(wg_iface_name "$id")"
  if command -v systemctl >/dev/null 2>&1; then
    wg_install_service "$id" || { wg_print_service_failure "$id"; return 1; }
  else
    wg_safe_cleanup_runtime "$id" || return 1
    wg-quick up "$ifc" || return 1
    tunnel_iface_is_up "$ifc" || return 1
  fi
}
wg_commit_and_start() {
  local id="$1" backup had_config=0 had_meta=0 was_up=0 conf meta
  conf="$(wg_config_file "$id")"; meta="$(wg_meta_file "$id")"
  wg_ensure_transport_ready "$id" || return 1
  mkdir -p "$WG_META_DIR" || return 1
  backup="$(mktemp -d "$WG_META_DIR/.update.XXXXXX")" || return 1
  if [ -f "$conf" ]; then cp -p "$conf" "$backup/config" || { rm -rf "$backup"; return 1; }; had_config=1; fi
  if [ -f "$meta" ]; then cp -p "$meta" "$backup/meta" || { rm -rf "$backup"; return 1; }; had_meta=1; fi
  tunnel_iface_is_up "$(wg_iface_name "$id")" && was_up=1
  if wg_write_config "$id" && wg_save_meta && wg_apply_firewall_rules "$id" && wg_start_runtime "$id"; then
    enable_ip_forward
    rm -rf "$backup"
    return 0
  fi
  err_msg "WireGuard $id configuration/startup failed."
  if [ "$had_config" -eq 1 ] && [ "$had_meta" -eq 1 ]; then
    cp -p "$backup/config" "$conf" && cp -p "$backup/meta" "$meta" || {
      err_msg "Could not restore previous files; backup retained at $backup."; return 1;
    }
    warn_msg "Previous WireGuard config and metadata restored."
    if [ "$was_up" -eq 1 ]; then
      if wg_load_meta "$id" && wg_start_runtime "$id"; then
        warn_msg "Previous WireGuard tunnel restarted successfully."
      else
        err_msg "Previous settings restored, but the previous tunnel could not restart; check its service log."
      fi
    fi
  else
    # Keep a new failed tunnel's generated config/metadata for repair and diagnostics.
    warn_msg "Saved files, if generated, were retained for repair; no successful connection was reported."
  fi
  rm -rf "$backup"
  return 1
}
# interactive=1 only from the menu; background migrations must never wait for input.
wg_choose_auto_endpoint() {
  local id="$1" role="$2" interactive="${3:-0}"
  local gre_up=0 plus_up=0 selected="" choice
  WG_ENDPOINT_MODE="public"
  WG_ENDPOINT_IP="${REMOTE_PUBLIC_IP:-}"
  WG_TRANSPORT_IFACE=""
  tunnel_iface_is_up "$(gre_iface "$id")" && gre_up=1
  tunnel_iface_is_up "$(greplus_iface "$id")" && plus_up=1
  if [[ $interactive == 1 ]]; then
    local default="${saved_mode:-}"
    if [[ -z $default ]]; then
      default=public
      if ((gre_up)); then default=gre; elif ((plus_up)); then default=greplus; fi
    fi
    echo "Transport: 1) Public  2) gre$id (up=$gre_up)  3) greplus$id (up=$plus_up)"
    ui_read "Transport [Enter=$default, 00=back]: " choice || return 99
    case "${choice:-$default}" in
      00) return 99 ;;
      public|1) return 0 ;;
      gre|2) selected=gre ;;
      greplus|3) selected=greplus ;;
      *) err_msg "Invalid transport"; return 1 ;;
    esac
  elif ((gre_up)); then selected=gre
  elif ((plus_up)); then selected=greplus
  else return 0; fi
  if [[ $interactive == 1 ]]; then
    local previous="$id" selected_id
    if [[ $selected == "${saved_mode:-}" && ${saved_transport:-} =~ ^(greplus|gre)([0-9]+)$ ]]; then previous="${BASH_REMATCH[2]}"; fi
    ui_read "$selected transport ID [Enter=$previous, 00=back]: " selected_id || return 99
    [[ $selected_id != 00 ]] || return 99
    id="${selected_id:-$previous}"
    validate_tunnel_id "$id" || { err_msg "Invalid transport number"; return 1; }
  fi
  local config remote_inner transport_role remote_public
  case "$selected" in
    gre)
      WG_TRANSPORT_IFACE="$(gre_iface "$id")"
      remote_inner="$(gre_remote_inner_ip_for_role "$id" "$role")"
      config="$(gre_config_file "$id")"
      ;;
    greplus)
      WG_TRANSPORT_IFACE="$(greplus_iface "$id")"
      remote_inner="$(greplus_remote_inner_ip_for_role "$id" "$role")"
      config="$(greplus_config_file "$id")"
      ;;
  esac
  # Read saved transport data in a subshell: sourcing it directly would overwrite WG state.
  [[ -f "$config" ]] || { err_msg "Missing transport config"; return 1; }
  if [ -f "$config" ]; then
    transport_role="$(load_values "$config" || exit 1; printf '%s' "${ROLE:-}")" || return 1
    if [ -n "$transport_role" ] && [ "$transport_role" != "$role" ]; then
      echo "Selected transport role differs from WireGuard role. Choose the matching server role." >&2
      return 1
    fi
    remote_public="$(load_values "$config" || exit 1; printf '%s' "${REMOTE_PUBLIC_IP:-}")"
    if [ -n "$remote_public" ]; then REMOTE_PUBLIC_IP="$remote_public"; fi
  fi
  WG_ENDPOINT_MODE="$selected"
  WG_ENDPOINT_IP="$remote_inner"
  echo "WireGuard transport: $selected ($WG_TRANSPORT_IFACE), endpoint $WG_ENDPOINT_IP"
  return 0
}
wg_select_local_port() {
  local id="$1" saved="${2:-}" actual=""
  if [ -n "$saved" ] && tunnel_iface_is_up "$(wg_iface_name "$id")"; then
    actual="$(wg show "$(wg_iface_name "$id")" listen-port 2>/dev/null || true)"
    if [ "$actual" = "$saved" ] && ! udp_port_in_saved_configs "$saved" wireguard "$id"; then
      printf '%s\n' "$saved"
      return 0
    fi
  fi
  auto_select_udp_port "$(wg_default_port "$id")" "$saved" wireguard "$id"
}
wg_prompt_remote_port() {
  local default_port="${1:-$(wg_default_port "$TUNNEL_ID")}" input
  echo "Use the ListenPort shown on the OTHER server (it may differ from this server)."
  ui_read "REMOTE WireGuard UDP port [$default_port] (00=menu): " input || return 99
  if is_main_menu_token "$input"; then return_main_msg; return 99; fi
  input="${input:-$default_port}"
  validate_port "$input" || { err_msg "Invalid remote UDP port."; return 1; }
  REMOTE_WG_PORT="$((10#$input))"
  WG_REMOTE_PORT_CONFIRMED=1
}
wg_ensure_transport_ready() {
  local id="$1" ifc="${WG_TRANSPORT_IFACE:-}" service config expected_ip attempt
  if [[ ${WG_ENDPOINT_MODE:-public} != public ]]; then
    id="${ifc#"$WG_ENDPOINT_MODE"}"
    validate_tunnel_id "$id" && [[ $ifc == "$WG_ENDPOINT_MODE$id" ]] || return 1
  fi
  case "${WG_ENDPOINT_MODE:-public}" in
    gre) service="$(gre_service_name "$id")"; config="$(gre_config_file "$id")" ;;
    greplus) service="$(greplus_service_name "$id")"; config="$(greplus_config_file "$id")" ;;
    public) return 0 ;;
    *) err_msg "Unsupported WireGuard transport: ${WG_ENDPOINT_MODE:-empty}"; return 1 ;;
  esac
  [ -n "$ifc" ] || { err_msg "Transport interface is missing from metadata."; return 1; }
  # Type=simple only means the supervisor has started, not that its interface is ready.
  if ! tunnel_iface_is_up "$ifc" && [ -f "$config" ] && command -v systemctl >/dev/null 2>&1; then
    systemctl start "$service" || return 1
  fi
  for attempt in 1 2 3 4 5; do
    if tunnel_iface_is_up "$ifc"; then
      expected_ip="$(ip -o -4 addr show dev "$ifc" | awk '$3=="inet" {split($4,a,"/"); print a[1]; exit}')"
      validate_ipv4 "$expected_ip" || { err_msg "$ifc has no IPv4 address."; return 1; }
      validate_ipv4 "${WG_ENDPOINT_IP:-}" || { err_msg "Invalid transport endpoint."; return 1; }
      # Pin only the GRE inner peer, so overlay AllowedIPs cannot cause recursive routing.
      ip -4 route replace "$WG_ENDPOINT_IP/32" dev "$ifc" src "$expected_ip" || return 1
      return 0
    fi
    sleep 1
  done
  err_msg "Selected transport $ifc is not UP; WireGuard startup was stopped."
  return 1
}
wg_fix_peer_port() {
  local id="${1:-}" port="${2:-}" conf meta backup old_port was_up=0
  validate_tunnel_id "$id" && validate_port "$port" || { err_msg "Usage: --fix-wg-port <tunnel ID> <REMOTE ListenPort>"; return 1; }
  id="$((10#$id))"; port="$((10#$port))"
  wg_ensure_tools || return 1
  install_manager_binary || return 1
  wg_load_meta "$id" || { err_msg "Missing metadata for WireGuard $id."; return 1; }
  validate_wg_public_key "$REMOTE_WG_PUBLIC_KEY" || { err_msg "The remote public key is missing/invalid."; return 1; }
  [ -s "$(wg_private_key_file "$id")" ] || { err_msg "Private key is missing; it was not regenerated."; return 1; }
  validate_ipv4 "$(wg_auto_endpoint_ip)" || { err_msg "Invalid saved endpoint IP."; return 1; }
  conf="$(wg_config_file "$id")"; meta="$(wg_meta_file "$id")"
  [ -f "$conf" ] || { err_msg "Saved WireGuard config is missing."; return 1; }
  backup="$(mktemp -d "$WG_META_DIR/.port-fix.XXXXXX")" || return 1
  cp -p "$conf" "$backup/config" && cp -p "$meta" "$backup/meta" || { rm -rf "$backup"; return 1; }
  tunnel_iface_is_up "$(wg_iface_name "$id")" && was_up=1
  old_port="$REMOTE_WG_PORT"
  REMOTE_WG_PORT="$port"; WG_REMOTE_PORT_CONFIRMED=1
  if wg_write_config "$id" && wg_save_meta && wg_apply_firewall_rules "$id"; then
    if [ "$was_up" -eq 1 ]; then
      if wg set "$(wg_iface_name "$id")" peer "$REMOTE_WG_PUBLIC_KEY" endpoint "$(wg_auto_endpoint_ip):$port"; then
        rm -rf "$backup"
        ok_msg "WireGuard $id peer port updated: $old_port -> $port (runtime, config, metadata)."
        echo "Endpoint: $(wg_auto_endpoint_ip):$port; LOCAL ListenPort: $LOCAL_WG_PORT"
        return 0
      fi
    elif wg_start_runtime "$id"; then
      rm -rf "$backup"
      ok_msg "WireGuard $id started with remote port $port."
      return 0
    fi
  fi
  if ! cp -p "$backup/config" "$conf" || ! cp -p "$backup/meta" "$meta"; then
    err_msg "Repair failed; could not restore files. Backup retained at $backup."; return 1
  fi
  rm -rf "$backup"
  err_msg "Port repair failed; previous config and metadata restored."
  return 1
}
wg_service_preflight() (
  local id="$1"
  wg_load_meta "$id" || { err_msg "Missing WireGuard metadata for $id."; return 1; }
  [ -n "$REMOTE_WG_PUBLIC_KEY" ] || { err_msg "WireGuard $id is pending the remote public key."; return 1; }
  wg_ensure_transport_ready "$id" || return 1
  wg_apply_firewall_rules "$id"
)
wg_migrate_legacy_wss_meta() {
  local id="$1" old_mode
  wg_load_meta "$id" || return 0
  old_mode="${WG_ENDPOINT_MODE:-public}"
  [[ "$old_mode" == wss-* ]] || return 0
  LOCAL_WG_PORT="$(wg_default_port "$id")"
  REMOTE_WG_PORT="$LOCAL_WG_PORT"
  WG_ENDPOINT_MODE="public"
  WG_ENDPOINT_IP="${REMOTE_PUBLIC_IP:-}"
  WG_TRANSPORT_IFACE=""
  WG_MTU="1420"
  wg_choose_auto_endpoint "$id" "${ROLE:-1}" || true
  if [[ "$WG_ENDPOINT_MODE" == gre || "$WG_ENDPOINT_MODE" == greplus ]]; then
    WG_MTU="$(wg_mtu_for_gre "$id")"
  fi
  if [ -n "${REMOTE_WG_PUBLIC_KEY:-}" ] && [ -s "$(wg_private_key_file "$id")" ]; then
    wg_write_config "$id" >/dev/null 2>&1 || return 1
  fi
  wg_save_meta >/dev/null 2>&1 || return 1
  wss_remove_one "$id" || true
  diagnostic_event "MIGRATE" "wireguard-$id" "legacy $old_mode metadata converted to $WG_ENDPOINT_MODE transport"
  if systemctl is-enabled --quiet "$(wg_service_name "$id")" 2>/dev/null && [ -n "${REMOTE_WG_PUBLIC_KEY:-}" ]; then
    systemctl restart "$(wg_service_name "$id")" >/dev/null 2>&1 || true
  fi
}
wg_mtu_for_gre() {
  local id="$1" parent_mtu="" calculated parent_ifc
  parent_ifc="${WG_TRANSPORT_IFACE:-$(gre_iface "$id")}"
  parent_mtu="$(ip -o link show dev "$parent_ifc" 2>/dev/null | awk '{for(i=1;i<=NF;i++) if($i=="mtu") {print $(i+1); exit}}')"
  [[ "$parent_mtu" =~ ^[0-9]+$ ]] || parent_mtu=1390
  calculated=$((parent_mtu - 60))
  [ "$calculated" -lt 576 ] && return 1
  [ "$calculated" -gt 1420 ] && calculated=1420
  echo "$calculated"
}
wg_menu_config_tunnel() {
  wg_ensure_tools || return 1
  show_header "Configure WireGuard Tunnel"
  prompt_role || return
  local selected_role existing_local_ip existing_remote_ip existing_peer_key
  selected_role="$ROLE"
  echo
  # The common menu has already selected the ID.
  existing_local_ip=""
  existing_remote_ip=""
  existing_peer_key=""
  local existing_wg_port existing_remote_port existing_remote_port_confirmed
  local existing_extra="" saved_mode="" saved_transport=""
  existing_wg_port=""; existing_remote_port=""; existing_remote_port_confirmed=0
  if [[ ${edit_action:-} != recreate ]] && wg_load_meta "$TUNNEL_ID"; then
    saved_transport="${WG_TRANSPORT_IFACE:-}"; existing_extra="${EXTRA_ALLOWED_IPS:-}"; saved_mode="${WG_ENDPOINT_MODE:-public}"
    existing_local_ip="${LOCAL_PUBLIC_IP:-}"
    existing_remote_ip="${REMOTE_PUBLIC_IP:-}"
    existing_peer_key="${REMOTE_WG_PUBLIC_KEY:-}"
    existing_wg_port="${LOCAL_WG_PORT:-}"
    existing_remote_port="${REMOTE_WG_PORT:-}"
    existing_remote_port_confirmed="${WG_REMOTE_PORT_CONFIRMED:-0}"
  fi
  ROLE="$selected_role"
  REMOTE_WG_PUBLIC_KEY="$existing_peer_key"
  REMOTE_PUBLIC_IP="$existing_remote_ip"
  wg_choose_auto_endpoint "$TUNNEL_ID" "$ROLE" 1 || return $?
  if [ "${WG_ENDPOINT_MODE:-public}" = "public" ]; then
    prompt_remote_public_ip "$existing_remote_ip" || return
    WG_ENDPOINT_IP="$REMOTE_PUBLIC_IP"
  fi
  echo
  wg_print_ip_plan "$TUNNEL_ID"
  echo
  echo "For servers with multiple IP addresses, choose the exact LOCAL IPv4 that the other side should use as this server endpoint."
  echo "WireGuard listens on the generated UDP port; this value is saved and shown so the peer can use the correct IP."
  prompt_local_tunnel_ip "${existing_local_ip:-$(detect_local_public_ip || true)}" "Enter LOCAL server Public IPv4 for WireGuard endpoint" || return
  if [[ $WG_ENDPOINT_MODE == public ]]; then
    local actual_source
    actual_source="$(ip -4 route get "$REMOTE_PUBLIC_IP" | awk '{for(i=1;i<=NF;i++) if($i=="src"){print $(i+1);exit}}')"
    echo "Endpoint IP: $LOCAL_PUBLIC_IP | route source: ${actual_source:-unknown}"
    [[ $actual_source == "$LOCAL_PUBLIC_IP" ]] || warn_msg "WireGuard does not bind exclusively to the selected IP."
  fi
  echo
  LOCAL_WG_PORT="${existing_wg_port:-$(wg_default_port "$TUNNEL_ID")}"
  REMOTE_WG_PORT="$(wg_default_port "$TUNNEL_ID")"
  WG_REMOTE_PORT_CONFIRMED=0
  if [ "$existing_remote_port_confirmed" = 1 ] && validate_port "$existing_remote_port"; then
    REMOTE_WG_PORT="$existing_remote_port"
    WG_REMOTE_PORT_CONFIRMED=1
  elif [ -n "$existing_remote_port" ] && [ "$existing_remote_port" != "$REMOTE_WG_PORT" ]; then
    warn_msg "Old saved peer port $existing_remote_port needs confirmation. The default is now $REMOTE_WG_PORT for tunnel $TUNNEL_ID."
    echo "If the OTHER server really uses $existing_remote_port, enter it explicitly at the remote-port prompt."
  fi
  EXTRA_ALLOWED_IPS="${existing_extra:-}"
  case "${WG_ENDPOINT_MODE:-public}" in
    gre|greplus) WG_MTU="$(wg_mtu_for_gre "$TUNNEL_ID")" || return 1 ;;
    *) WG_MTU="1420" ;;
  esac
  echo
  echo "Auto WireGuard values for tunnel $TUNNEL_ID:"
  echo "  Local public/endpoint IP: $LOCAL_PUBLIC_IP"
  echo "  Local UDP ListenPort   : $LOCAL_WG_PORT"
  echo "  Remote endpoint port   : $REMOTE_WG_PORT"
  echo "  Endpoint mode          : ${WG_ENDPOINT_MODE:-public}"
  echo "  Endpoint IP            : ${WG_ENDPOINT_IP:-${REMOTE_PUBLIC_IP:-UNKNOWN}}"
  echo "  MTU                    : $WG_MTU"
  if [[ "${WG_ENDPOINT_MODE:-public}" == gre || "${WG_ENDPOINT_MODE:-public}" == greplus ]]; then
    echo "  Transport interface    : ${WG_TRANSPORT_IFACE:-gre$TUNNEL_ID}"
  fi
  echo "  AllowedIPs             : peer /32 ${EXTRA_ALLOWED_IPS:-}"
  if [ -n "$REMOTE_WG_PUBLIC_KEY" ]; then
    echo "  Remote public key      : already saved"
    echo
    echo "Saved remote peer key found."
    echo "Press Enter to keep it, paste a new peer public key to replace it, or type CLEAR to reset this tunnel to pending."
    local peer_key_input
    ui_read "REMOTE WireGuard public key [keep/CLEAR/new] (00=menu): " peer_key_input || return 99
    if is_main_menu_token "$peer_key_input"; then return_main_msg; return 99; fi
    if [ "${peer_key_input^^}" = "CLEAR" ]; then
      REMOTE_WG_PUBLIC_KEY=""
    elif [ -n "$peer_key_input" ]; then
      REMOTE_WG_PUBLIC_KEY="$(normalize_wg_public_key "$peer_key_input")"
    fi
  fi
  echo
  # Peer key input is completed before deleting the existing runtime interface.
  if [ -z "$REMOTE_WG_PUBLIC_KEY" ]; then
    wg_generate_keys "$TUNNEL_ID" || return 1
    echo "Local WireGuard public key: $(cat "$(wg_public_key_file "$TUNNEL_ID")")"
    ui_read "REMOTE WireGuard public key (Enter=pending, 00=menu): " REMOTE_WG_PUBLIC_KEY || return 99
    if is_main_menu_token "$REMOTE_WG_PUBLIC_KEY"; then return_main_msg; return 99; fi
    REMOTE_WG_PUBLIC_KEY="$(normalize_wg_public_key "$REMOTE_WG_PUBLIC_KEY")"
  fi
  if [ -n "$REMOTE_WG_PUBLIC_KEY" ]; then
    validate_wg_public_key "$REMOTE_WG_PUBLIC_KEY" || { err_msg "Invalid remote public key; current tunnel was left running."; return 1; }
    wg_generate_keys "$TUNNEL_ID" || return 1
    if [ "$REMOTE_WG_PUBLIC_KEY" = "$(cat "$(wg_public_key_file "$TUNNEL_ID")")" ]; then
      err_msg "Use the OTHER server's public key; current tunnel was left running."
      return 1
    fi
  fi
  wg_prompt_remote_port "$REMOTE_WG_PORT" || return $?
  LOCAL_WG_PORT="$(wg_select_local_port "$TUNNEL_ID" "$existing_wg_port")" || return 1
  echo "Final UDP ports: LOCAL ListenPort=$LOCAL_WG_PORT / REMOTE Endpoint port=$REMOTE_WG_PORT"
  run_maintenance_action wg_create_tunnel 0 || { local rc=$?; [ "$rc" -eq 99 ] || err_msg "WireGuard tunnel creation failed"; return "$rc"; }
}
wg_check_one_tunnel() {
  local id="$1"
  local ifc svc last age now endpoint_line transfer_line
  ifc="$(wg_iface_name "$id")"
  svc="$(wg_service_name "$id")"
  echo
  echo "WireGuard tunnel $id ($ifc) status"
  echo "------------------------------------"
  if wg_load_meta "$id"; then
    echo "Saved role           : ${SERVER_ROLE:-unknown}"
    echo "Local public IP     : ${LOCAL_PUBLIC_IP:-unknown}"
    echo "Local WG IP         : ${LOCAL_WG_IP:-unknown}"
    echo "Remote WG IP        : ${REMOTE_WG_IP:-unknown}"
    echo "Endpoint mode       : ${WG_ENDPOINT_MODE:-public}"
    echo "Remote endpoint     : ${WG_ENDPOINT_IP:-${REMOTE_PUBLIC_IP:-unknown}}:${REMOTE_WG_PORT:-$(wg_default_port "$id")}" 
    case "${WG_ENDPOINT_MODE:-public}" in
      gre|greplus) echo "Transport interface : ${WG_TRANSPORT_IFACE:-}" ;;
    esac
    echo "Local UDP port      : ${LOCAL_WG_PORT:-$(wg_default_port "$id")}" 
    echo "WireGuard MTU       : ${WG_MTU:-unknown}" 
    if [ -n "${REMOTE_WG_PUBLIC_KEY:-}" ]; then
      echo "Remote peer key     : set"
    else
      echo "Remote peer key     : PENDING"
    fi
  else
    echo "No metadata found for tunnel $id."
  fi
  if command -v systemctl >/dev/null 2>&1; then
    echo "Systemd service     : $(systemctl is-active "$svc" 2>/dev/null || true) / $(systemctl is-enabled "$svc" 2>/dev/null || true)"
  fi
  if ip link show "$ifc" >/dev/null 2>&1; then
    echo "$ifc interface      : exists"
    ip -br addr show "$ifc" 2>/dev/null || true
    if command -v wg >/dev/null 2>&1; then
      echo
      echo "wg show summary:"
      wg show "$ifc" || true
      endpoint_line="$(wg show "$ifc" endpoints 2>/dev/null || true)"
      transfer_line="$(wg show "$ifc" transfer 2>/dev/null || true)"
      last="$(wg show "$ifc" latest-handshakes 2>/dev/null | awk 'NR==1{print $2}' || true)"
      echo
      echo "Endpoint       : ${endpoint_line:-unknown}"
      echo "Transfer       : ${transfer_line:-unknown}"
      if [ -z "$last" ] || [ "$last" = "0" ]; then
        echo "Latest handshake: never"
      else
        now="$(date +%s)"
        age=$((now - last))
        echo "Latest handshake: ${age}s ago"
      fi
    fi
    if wg_load_meta "$id" && [ -n "${REMOTE_WG_IP:-}" ]; then
      echo
      echo "Pinging remote WireGuard inner IP $REMOTE_WG_IP (4 tries)..."
      if ping -n -I "$ifc" -c 4 "$REMOTE_WG_IP" >/tmp/wg_ping_$$.log 2>&1; then
        cat /tmp/wg_ping_$$.log
        echo "[OK] WireGuard inner tunnel is UP"
      else
        cat /tmp/wg_ping_$$.log
        echo "[WARN] WireGuard inner ping failed"
        last="$(wg show "$ifc" latest-handshakes 2>/dev/null | awk 'NR==1{print $2}' || true)"
        if [ -z "$last" ] || [ "$last" = "0" ]; then
          if [[ "${WG_ENDPOINT_MODE:-public}" == gre || "${WG_ENDPOINT_MODE:-public}" == greplus ]]; then
            echo "Diagnosis: no WireGuard handshake yet. WireGuard is using ${WG_ENDPOINT_MODE} transport. Check that transport $WG_TRANSPORT_IFACE still pings, the peer public key is correct, and UDP ${LOCAL_WG_PORT:-$(wg_default_port "$id")} is allowed over ${WG_TRANSPORT_IFACE:-transport interface} on both servers."
          else
            echo "Diagnosis: no WireGuard handshake yet. Check the peer public key, remote public IP, UDP port ${REMOTE_WG_PORT:-$(wg_default_port "$id")}, and firewall/NAT on both servers. If public UDP/WireGuard is blocked but GRE works, re-run create/update after GRE is up; v6 will auto-use GRE as WireGuard transport."
          fi
        else
          now="$(date +%s)"
          age=$((now - last))
          if [ "$age" -gt 180 ]; then
            echo "Diagnosis: last handshake is old (${age}s). The UDP path or endpoint may have changed, or the peer service may be down."
          else
            echo "Diagnosis: handshake exists but ping failed. Check AllowedIPs, firewall on the WireGuard interface, and rp_filter. The repair option can re-apply firewall rules and restart the service."
          fi
        fi
      fi
      rm -f /tmp/wg_ping_$$.log
    else
      echo "No saved WireGuard metadata for tunnel $id; save config first for inner ping test."
    fi
  else
    echo "$ifc interface      : not found"
    if wg_load_meta "$id" && [ -z "${REMOTE_WG_PUBLIC_KEY:-}" ]; then
      echo "This tunnel is PENDING because the remote peer public key has not been added yet."
      echo "Ping will not work until both sides have each other's public keys and the service starts."
    fi
    if [ -f "$(wg_config_file "$id")" ]; then
      echo "Config exists: $(wg_config_file "$id")"
    fi
    if command -v systemctl >/dev/null 2>&1; then
      echo
      echo "Last service log lines:"
      journalctl -u "$svc" -n 20 --no-pager 2>/dev/null || true
    fi
  fi
}
wg_safe_cleanup_runtime() {
  local id="$1"
  local ifc svc
  validate_tunnel_id "$id" || return 1
  ifc="$(wg_iface_name "$id")"
  svc="$(wg_service_name "$id")"
  # Safe cleanup only for this WireGuard tunnel. Never flush main routing table.
  if command -v systemctl >/dev/null 2>&1; then
    systemctl stop "$svc" >/dev/null 2>&1 || true
  fi
  if command -v wg-quick >/dev/null 2>&1; then
    wg-quick down "$ifc" >/dev/null 2>&1 || true
  fi
  ip link delete "$ifc" 2>/dev/null || true
  # Remove only stale routes that belong to this interface/this tunnel subnet.
  # This is intentionally narrow and cannot remove the server default route.
  ip route show 2>/dev/null | awk -v ifc="$ifc" -v pfx="10.20.$id." '$0 ~ "dev "ifc && $1 ~ "^"pfx {print $1}' | while read -r dst; do
    [ -n "$dst" ] && ip route del "$dst" dev "$ifc" 2>/dev/null || true
  done
  ip route del "10.20.$id.0/30" dev "$ifc" 2>/dev/null || true
  ip route del "10.20.$id.1/32" dev "$ifc" 2>/dev/null || true
  ip route del "10.20.$id.2/32" dev "$ifc" 2>/dev/null || true
  if command -v systemctl >/dev/null 2>&1; then
    systemctl reset-failed "$svc" >/dev/null 2>&1 || true
  fi
}
wg_udp_port_busy_after_cleanup() {
  local id="$1"
  local port="$2"
  validate_tunnel_id "$id" || return 1
  [ -n "$port" ] || return 1
  wg_safe_cleanup_runtime "$id" >/dev/null 2>&1 || true
  udp_port_is_listening "$port"
}
wg_install_service() {
  local id="${1:-${TUNNEL_ID:-}}"
  local ifc svc
  if ! validate_tunnel_id "$id"; then
    echo "Cannot enable WireGuard service: invalid tunnel number" >&2
    return 1
  fi
  if ! command -v systemctl >/dev/null 2>&1; then
    echo "systemctl not available on this system; cannot enable WireGuard service." >&2
    return 1
  fi
  if [ ! -f "$(wg_config_file "$id")" ]; then
    echo "WireGuard config not found: $(wg_config_file "$id")" >&2
    return 1
  fi
  ifc="$(wg_iface_name "$id")"
  svc="$(wg_service_name "$id")"
  # Install this manager path so systemd can re-apply firewall rules on every boot/restart.
  mkdir -p "$(dirname "$INSTALL_BIN")"
  if ! install_manager_binary; then
    echo "Failed to install the persistent manager copy at $INSTALL_BIN" >&2
    return 1
  fi
  install_health_monitor || return 1
  diagnostic_prepare_logs || return 1
  mkdir -p "/etc/systemd/system/wg-quick@$ifc.service.d"
  local transport_after=""
  if wg_load_meta "$id"; then
    case "${WG_ENDPOINT_MODE:-public}" in
      gre) transport_after="$(gre_service_name "${WG_TRANSPORT_IFACE#gre}")" ;;
      greplus) transport_after="$(greplus_service_name "${WG_TRANSPORT_IFACE#greplus}")" ;;
    esac
  fi
  if [ -n "$transport_after" ]; then
    cat > "/etc/systemd/system/wg-quick@$ifc.service.d/10-gretun-firewall.conf" <<EOF_WG_FW
[Unit]
After=network-online.target $transport_after
Wants=$transport_after
[Service]
ExecStartPre=/bin/bash $INSTALL_BIN --service prepare-wg $id
StandardOutput=append:$DIAG_SERVICE_LOG
StandardError=append:$DIAG_SERVICE_LOG
EOF_WG_FW
  else
    cat > "/etc/systemd/system/wg-quick@$ifc.service.d/10-gretun-firewall.conf" <<EOF_WG_FW
[Unit]
After=network-online.target
[Service]
ExecStartPre=/bin/bash $INSTALL_BIN --service prepare-wg $id
StandardOutput=append:$DIAG_SERVICE_LOG
StandardError=append:$DIAG_SERVICE_LOG
EOF_WG_FW
  fi
  systemctl daemon-reload
  wg_service_preflight "$id" || return 1
  # Avoid stale interface/socket/route bugs, but only touch this WireGuard tunnel.
  wg_safe_cleanup_runtime "$id" >/dev/null 2>&1 || true
  if wg_load_meta "$id" && [ -n "${LOCAL_WG_PORT:-}" ] && udp_port_is_listening "$LOCAL_WG_PORT"; then
    err_msg "UDP port $LOCAL_WG_PORT is still busy after cleaning $ifc."
    echo "Check what owns it with: ss -lunp | grep ':$LOCAL_WG_PORT'" >&2
    echo "Then re-run create/update; the script can choose another free port if the saved one is cleared or changed." >&2
    return 1
  fi
  systemctl enable "$svc" || return 1
  if systemctl restart "$svc" && tunnel_iface_is_up "$ifc"; then
    echo "WireGuard service enabled and started ($svc)"
    return 0
  fi
  return 1
}
wg_restart_one_tunnel() {
  local id="$1"
  local ifc svc
  if ! validate_tunnel_id "$id"; then
    echo "Invalid WireGuard tunnel number." >&2
    return 1
  fi
  ifc="$(wg_iface_name "$id")"
  svc="$(wg_service_name "$id")"
  if ! wg_load_meta "$id"; then
    echo "No saved WireGuard metadata found for tunnel $id." >&2
    return 1
  fi
  if [ -z "${REMOTE_WG_PUBLIC_KEY:-}" ]; then
    echo "Tunnel $id is pending. Add the OTHER server public key first." >&2
    return 1
  fi
  wg_ensure_tools || return 1
  wg_generate_keys "$id" || return 1
  wg_ensure_transport_ready "$id" || return 1
  wg_write_config "$id" || return 1
  enable_ip_forward
  wg_apply_firewall_rules "$id" || return 1
  echo "Restarting WireGuard tunnel $id ($ifc)..."
  if command -v systemctl >/dev/null 2>&1; then
    wg_install_service "$id" || { wg_print_service_failure "$id"; return 1; }
  else
    wg_safe_cleanup_runtime "$id" || return 1
    wg-quick up "$ifc" || return 1
  fi
  echo "[OK] Restarted $ifc"
  wg_check_one_tunnel "$id"
}
wg_apply_firewall_rules() (
  local id="$1" ifc
  wg_load_meta "$id" || return 1
  ifc="$(wg_iface_name "$id")"
  validate_ipv4 "$WG_ENDPOINT_IP" && validate_port "$LOCAL_WG_PORT" && validate_port "$REMOTE_WG_PORT" || return 1
  local -a incoming=()
  [[ -z $WG_TRANSPORT_IFACE ]] || incoming=(-i "$WG_TRANSPORT_IFACE")
  fw_rule "$ifc" INPUT "${incoming[@]}" -p udp -s "$WG_ENDPOINT_IP" --dport "$LOCAL_WG_PORT" &&
  fw_rule "$ifc" OUTPUT -p udp -d "$WG_ENDPOINT_IP" --dport "$REMOTE_WG_PORT" &&
  inner_rules "$ifc" "${REMOTE_WG_IP%%/*}"
)
wg_remove_firewall_rules() { fw_remove "$(wg_iface_name "$1")"; }
wg_remove_one_tunnel() {
  local id="$1"
  local ifc conf meta private public endpoint_mode=""
  ifc="$(wg_iface_name "$id")"
  conf="$(wg_config_file "$id")"
  meta="$(wg_meta_file "$id")"
  private="$(wg_private_key_file "$id")"
  public="$(wg_public_key_file "$id")"
  if wg_load_meta "$id"; then endpoint_mode="${WG_ENDPOINT_MODE:-}"; fi
  [[ -f $meta ]] || { err_msg "Refusing unmanaged $ifc"; return 1; }
  echo "Removing WireGuard tunnel $id ($ifc)..."
  if command -v systemctl >/dev/null 2>&1; then
    systemctl disable --now "$(wg_service_name "$id")" 2>/dev/null || true
  fi
  # Safe cleanup only for this WireGuard tunnel. Do not touch the main route table.
  wg_safe_cleanup_runtime "$id" >/dev/null 2>&1 || true
  wg_remove_firewall_rules "$id" || return 1
  if [ -f "$(wss_config_file "$id")" ]; then
    wss_remove_one "$id"
  fi
  rm -f "/etc/systemd/system/wg-quick@$ifc.service.d/10-gretun-firewall.conf"
  rm -f "$conf" "$meta" "$private" "$public"
  echo "- Config removed: $conf"
  echo "- Metadata removed: $meta"
  echo "- Key files removed: $private / $public"
  if command -v systemctl >/dev/null 2>&1; then
    systemctl daemon-reload || true
  fi
  echo "[OK] WireGuard tunnel $id removed."
}
# -----------------------------
# -----------------------------
# Legacy WSS cleanup helpers (creation/runtime removed in v12)
# -----------------------------
wss_config_file() { echo "$WSS_CONFIG_DIR/tunnel-$1.conf"; }
wss_service_name() { echo "gretun-wss@$1.service"; }
wss_collect_ids() {
  local f id
  [ -d "$WSS_CONFIG_DIR" ] || return 0
  for f in "$WSS_CONFIG_DIR"/tunnel-*.conf; do
    [ -e "$f" ] || continue
    id="${f##*/tunnel-}"; id="${id%.conf}"
    validate_tunnel_id "$id" && echo "$id"
  done | sort -n -u
}
wss_remove_one() {
  local id="$1" file port=""
  validate_tunnel_id "$id" || return 1
  file="$(wss_config_file "$id")"
  if [ -f "$file" ]; then
    port="$(sed -n "s/^WSS_BIND_PORT=['\"]\{0,1\}\([0-9][0-9]*\)['\"]\{0,1\}$/\1/p" "$file" | head -n1)"
  fi
  systemctl disable --now "$(wss_service_name "$id")" >/dev/null 2>&1 || true
  rm -f "$file"
  # Preserve untagged rules. The original owner cannot be verified.
  # Preserve externally owned UFW entries, including possible SSH rules.
}
# Legacy v10 Vira cleanup helpers. v11 cannot create or start Vira tunnels.
vira7_iface_name() { echo "vira7$1"; }
vira7_config_file() { echo "$VIRA7_CONFIG_DIR/tunnel-$1.conf"; }
vira7_service_name() { echo "vira7-tunnel@$1.service"; }
vira7_collect_ids() {
  local f id
  [ -d "$VIRA7_CONFIG_DIR" ] || return 0
  for f in "$VIRA7_CONFIG_DIR"/tunnel-*.conf; do
    [ -e "$f" ] || continue
    id="${f##*/tunnel-}"; id="${id%.conf}"
    validate_tunnel_id "$id" && echo "$id"
  done | sort -n -u
}
vira7_remove_one_tunnel() {
  local id="$1" ifc file port=""
  ifc="$(vira7_iface_name "$id")"; file="$(vira7_config_file "$id")"
  [ -f "$file" ] && port="$(awk -F= '$1=="VIRA7_PORT" || $1=="port" {gsub(/[\047\042[:space:]]/, "", $2); print $2; exit}' "$file" 2>/dev/null || true)"
  systemctl disable --now "$(vira7_service_name "$id")" >/dev/null 2>&1 || true
  ip link delete "$ifc" >/dev/null 2>&1 || true
  # Preserve untagged rules. The original owner cannot be verified.
  rm -f "$file"
  echo "[OK] Legacy Vira7 tunnel $id removed."
}
# Legacy v10 ViraTCP cleanup helpers. v11 cannot create or start Vira tunnels.
viratcp_iface_name() { echo "viratcp$1"; }
viratcp_config_file() { echo "$VIRATCP_CONFIG_DIR/tunnel-$1.conf"; }
viratcp_service_name() { echo "viratcp-tunnel@$1.service"; }
viratcp_collect_ids() {
  local f id
  [ -d "$VIRATCP_CONFIG_DIR" ] || return 0
  for f in "$VIRATCP_CONFIG_DIR"/tunnel-*.conf; do
    [ -e "$f" ] || continue
    id="${f##*/tunnel-}"; id="${id%.conf}"
    validate_tunnel_id "$id" && echo "$id"
  done | sort -n -u
}
viratcp_remove_one_tunnel() {
  local id="$1" ifc file port=""
  ifc="$(viratcp_iface_name "$id")"; file="$(viratcp_config_file "$id")"
  [ -f "$file" ] && port="$(awk -F= '$1=="VIRATCP_PORT" || $1=="port" {gsub(/[\047\042[:space:]]/, "", $2); print $2; exit}' "$file" 2>/dev/null || true)"
  systemctl disable --now "$(viratcp_service_name "$id")" >/dev/null 2>&1 || true
  ip link delete "$ifc" >/dev/null 2>&1 || true
  # Preserve untagged rules. The original owner cannot be verified.
  rm -f "$file"
  echo "[OK] Legacy ViraTCP tunnel $id removed."
}
# Shared helpers/menus
# -----------------------------
enable_ip_forward() {
  if [[ $(</proc/sys/net/ipv4/ip_forward) != 1 ]]; then
    sysctl -q -w net.ipv4.ip_forward=1 || return 1
  fi
  if [[ ! -e /etc/sysctl.d/99-gretun-forward.conf ]]; then
    printf 'net.ipv4.ip_forward=1\n' > /etc/sysctl.d/99-gretun-forward.conf || return 1
  fi
}
# -----------------------------
# VXLAN Plus uses its own service executable, VNI space, names and saved state.
VX_DIR=/etc/gretun-vxplus
VX_BIN=/usr/local/libexec/gretun-vxplus
VX_UNIT=/etc/systemd/system/gretun-vxplus@.service
vx_ids() {
  local f n
  for f in "$VX_DIR"/*.meta; do
    [[ -f $f ]] || continue
    n=${f##*/}; n=${n%.meta}
    validate_tunnel_id "$n" || return 1
    echo "$n"
  done | sort -n
}
vx_read() {
  validate_tunnel_id "$1" || return 1
  read -r vx_local vx_peer vx_role vx_port vx_mtu vx_q vx_tag < "$VX_DIR/$1.meta" || return 1
  validate_ipv4 "$vx_local" && validate_ipv4 "$vx_peer" && [[ $vx_local != "$vx_peer" && $vx_role == [12] ]] &&
    validate_port "$vx_port" && valid_mtu "$vx_mtu" && [[ $vx_q == fq || $vx_q == fq_codel ]] &&
    [[ $vx_tag =~ ^gtvx-[a-f0-9]{20}$ ]] || return 1
  vx_src="10.60.$1.$vx_role"; vx_dst="10.60.$1.$((3-vx_role))"
}
vx_save() {
  local tmp
  tmp=$(mktemp "$VX_DIR/.vx.XXXXXXXX") || return 1
  printf '%s %s %s %s %s %s %s\n' "$vx_local" "$vx_peer" "$vx_role" "$vx_port" "$vx_mtu" "$vx_q" "$vx_tag" > "$tmp" &&
    mv "$tmp" "$VX_DIR/$1.meta" || { rm -f "$tmp"; return 1; }
}
vx_check() {
  python3 -I - "$1" "$vx_local" "$vx_peer" "$vx_port" "$vx_tag" <<'PYVX'
import ipaddress as ip, json,subprocess as sp,sys
n,a,b,p,tag=sys.argv[1:]
def net(*args):return json.loads(sp.check_output(['ip','-j',*args]))
def stop(msg):sys.exit('VXLAN Plus: '+msg)
dev='vxplus'+n
sub=ip.ip_network('10.60.'+n+'.0/30')
links={x['ifname']:x for x in net('-d','link','show')}
if dev in links:stop(dev+' already exists')
for x in links.values():
    info=x.get('linkinfo',{})
    if info.get('info_kind')=='vxlan':
        cfg=info.get('info_data',{})
        if str(cfg.get('id'))==str(760000+int(n)) or str(cfg.get('port'))==p:
            stop('VNI or UDP port used by '+x['ifname']+'. Check the selected ID and port.')
addresses=net('-4','addr','show')
assigned={}
for x in addresses:
    for item in x.get('addr_info',[]):
        assigned[item['local']]=x['ifname']
        if sub.overlaps(ip.ip_network(item['local']+'/'+str(item['prefixlen']),strict=False)):stop('subnet conflict on '+x['ifname'])
if a not in assigned or b in assigned or ip.IPv4Address(b) in sub:stop('invalid endpoint pair')
for row in net('-4','route','show','table','all'):
    dst=row.get('dst','default')
    if dst not in ('default','0.0.0.0/0') and sub.overlaps(ip.ip_network(dst,strict=False)): stop('route conflict '+dst)
r=net('-4','route','get',b,'from',a)[0]
uplink=r.get('dev')
if uplink!=assigned[a] or links[uplink].get('linkinfo',{}).get('info_kind') in ('gre','ipip','vxlan','xfrm','wireguard','tun'):stop('select a direct uplink address')
if int(p)<1024 or int(p)==4500 or sp.check_output(['ss','-H','-uan','sport','=',':'+p]).strip():stop('UDP port unavailable')
print(uplink,min(1500,int(links[uplink]['mtu']))-50)
PYVX
}
vx_owned() {
  [[ -f /sys/class/net/$1/ifalias && $(cat "/sys/class/net/$1/ifalias") == "$vx_tag" ]]
}
vx_rules() {
  local dev=$1
  fw_rule "$dev" INPUT -p udp -s "$vx_peer" -d "$vx_local" --dport "$vx_port" &&
  fw_rule "$dev" OUTPUT -p udp -s "$vx_local" -d "$vx_peer" --dport "$vx_port" &&
  inner_rules "$dev" "$vx_dst"
}
vx_drop() (
  local dev=vxplus$1
  vx_read "$1" || exit 1
  if ip link show dev "$dev" >/dev/null 2>&1; then
    vx_owned "$dev" || { err_msg "Refusing foreign $dev"; exit 1; }
    ip link del dev "$dev" || exit 1
  fi
  fw_remove "$dev"
)
vx_start() (
  local n=$1 dev=vxplus$1 parent cap pair
  vx_read "$n" || exit 1
  exec 8>/run/gretun-vxplus.lock || exit 1
  flock -w 20 8 || exit 1
  if ip link show dev "$dev" >/dev/null 2>&1; then
    vx_owned "$dev" || exit 1
  else
    pair=$(vx_check "$n") || exit 1
    read -r parent cap <<< "$pair"
    ((vx_mtu<=cap)) || { err_msg "Uplink MTU changed"; exit 1; }
    ip link add name "$dev" alias "$vx_tag" type vxlan id "$((760000+n))" local "$vx_local" remote "$vx_peer" ttl 64 dev "$parent" dstport "$vx_port" nolearning || exit 1
    if [[ -z $(cat "/sys/class/net/$dev/ifalias" 2>/dev/null) ]]; then
      ip link set dev "$dev" alias "$vx_tag" || exit 1
    fi
    ip addr add "$vx_src/30" dev "$dev" || { vx_drop "$n"; exit 1; }
  fi
  vx_owned "$dev" || exit 1
  ip link set dev "$dev" mtu "$vx_mtu" txqueuelen 1024 up || exit 1
  gp_queue "$dev" "$vx_q" || warn_msg "Kernel queue unchanged"
  vx_rules "$dev" || exit 1
  ip -4 route get "$vx_dst" from "$vx_src" | grep -F " dev $dev " >/dev/null || exit 1
)
vx_watch() {
  local n=$1 dev=vxplus$1
  vx_read "$n" || return 1
  while sleep 20; do
    if ! tunnel_iface_is_up "$dev"; then
      vx_start "$n" || return 1
    elif ! vx_owned "$dev"; then return 1
    fi
  done
}
vx_service() {
  local INSTALL_BIN=$VX_BIN tmp
  install_manager_binary || return 1
  tmp=$(mktemp "$VX_UNIT.XXXXXXXX") || return 1
  cat > "$tmp" <<UNIT
[Unit]
Description=GRE-TUN VXLAN Plus %i
Wants=network-online.target
After=network-online.target
StartLimitIntervalSec=0
[Service]
Type=simple
ExecStartPre=/bin/bash $VX_BIN --vx-start %i
ExecStart=/bin/bash $VX_BIN --vx-watch %i
ExecStopPost=/bin/bash $VX_BIN --vx-drop %i
Restart=on-failure
RestartSec=15
[Install]
WantedBy=multi-user.target
UNIT
  chmod 644 "$tmp" && mv "$tmp" "$VX_UNIT" && systemctl daemon-reload
}
vx_remove() (
  local n=$1 svc=gretun-vxplus@$1.service
  vx_read "$n" || exit 1
  systemctl disable --now "$svc" || exit 1
  vx_drop "$n" || exit 1
  rm -f "$VX_DIR/$n.meta"
)
vx_config() (
  local n=$1 svc=gretun-vxplus@$1.service dev=vxplus$1 fresh=1 pair parent cap choice mtu old_mtu old_q
  for tool in ip ss tc iptables python3 systemctl; do command -v "$tool" >/dev/null || { err_msg "Missing $tool"; exit 1; }; done
  warn_msg "VXLAN Plus is unencrypted. Use only with a trusted peer."
  if [[ -f $VX_DIR/$n.meta ]]; then
    vx_read "$n" || exit 1
    fresh=0; old_mtu=$vx_mtu; old_q=$vx_q
    echo "Update $dev | $vx_src -> $vx_dst | UDP $vx_port"
    confirm_yes "Keep endpoints and update only $dev (may interrupt this link)?" || exit 99
    if ip link show dev "$dev" >/dev/null 2>&1; then vx_owned "$dev" || exit 1; fi
    local LOCAL_PUBLIC_IP=$vx_local REMOTE_PUBLIC_IP=$vx_peer
    cap=$(gp_ceiling) || exit 1
    cap=$((cap-22))
  else
    prompt_role || exit $?
    prompt_local_tunnel_ip || exit $?
    prompt_remote_public_ip || exit $?
    vx_role=$ROLE; vx_local=$LOCAL_PUBLIC_IP; vx_peer=$REMOTE_PUBLIC_IP
    ui_read "Same UDP port on BOTH peers [$((42000+n)), 00=back]: " vx_port || exit 99
    [[ $vx_port != 00 ]] || exit 99
    vx_port=${vx_port:-$((42000+n))}
    validate_port "$vx_port" || { err_msg "Invalid UDP port"; exit 1; }
    vx_tag=$(python3 -I -c 'import secrets;print("gtvx-"+secrets.token_hex(10))') || exit 1
    pair=$(vx_check "$n") || exit 1
    read -r parent cap <<< "$pair"
  fi
  (( cap>=1280 )) || { err_msg "Insufficient uplink MTU"; exit 1; }
  ui_read "1 Throughput (fq) | 2 Low latency (FQ-CoDel) [1, 00=back]: " choice || exit 99
  case ${choice:-1} in 1) vx_q=fq ;; 2) vx_q=fq_codel ;; *) exit 99 ;; esac
  vx_mtu=$cap
  if command -v ping >/dev/null && gp_probe "$vx_local" "$vx_peer" 64; then
    if mtu=$(gp_search "$vx_local" "$vx_peer" "$cap" -22); then vx_mtu=$mtu; fi
  fi
  echo "MTU $vx_mtu | Queue $vx_q | UDP $vx_port"
  mkdir -p "$VX_DIR" || exit 1
  vx_service || exit 1
  vx_save "$n" || exit 1
  if ! systemctl enable "$svc" || ! systemctl restart "$svc"; then
    journalctl -u "$svc" -n 10 --no-pager || true
    if ((fresh)); then
      systemctl disable --now "$svc" && vx_drop "$n" && rm -f "$VX_DIR/$n.meta"
    else
      vx_mtu=$old_mtu; vx_q=$old_q
      vx_save "$n" && systemctl restart "$svc" || err_msg "Check $svc"
    fi
    exit 1
  fi
  vx_read "$n" || exit 1
  ok_msg "$dev | $vx_src -> $vx_dst | UDP $vx_port"
  echo "Use menu 4 to test connectivity after both sides are configured."
)


GT_DIR=/etc/gretun-links
GT_HELPER=/usr/local/libexec/gretun-links
gt_engine() {
  cat <<'PYLINK'
#!/usr/bin/python3
import asyncio as a, base64, fcntl, ipaddress, os, re, socket, ssl, struct, subprocess as sp, sys
from pathlib import Path
from contextlib import suppress
from shutil import which
from cryptography.hazmat.primitives import serialization as ser
from cryptography.hazmat.primitives.asymmetric import rsa,ed25519
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from datetime import datetime,timedelta,timezone
kind,n,local,peer,role,port=Path("meta").read_text().split()
n,role,port=int(n),int(role),int(port)
dev=kind+str(n)
prefix="10.%d.%d."%({"tinc":40,"wstun":50,"sshtun":70}[kind],n)
src,dst=prefix+str(role),prefix+str(3-role)
def cmd(*args): sp.run(args,check=True)
def identity():
    key=ed25519.Ed25519PrivateKey.generate() if kind=="sshtun" else rsa.generate_private_key(public_exponent=65537,key_size=3072)
    if kind=="wstun":
        name=x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME,dev+"-"+str(role))])
        now=datetime.now(timezone.utc)
        cert=(x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
              .serial_number(x509.random_serial_number()).not_valid_before(now-timedelta(days=1))
              .not_valid_after(now+timedelta(days=1825)).add_extension(x509.BasicConstraints(ca=False,path_length=None),critical=True)
              .sign(key,hashes.SHA256()))
        public=cert.public_bytes(ser.Encoding.DER)
        Path("cert.pem").write_bytes(cert.public_bytes(ser.Encoding.PEM))
    else:
        public=key.public_key().public_bytes(ser.Encoding.DER,ser.PublicFormat.SubjectPublicKeyInfo)
    fmt=ser.PrivateFormat.OpenSSH if kind=="sshtun" else ser.PrivateFormat.TraditionalOpenSSL
    Path("private").write_bytes(key.private_bytes(ser.Encoding.PEM,fmt,ser.NoEncryption()))
    Path("code").write_text("%s-%d-%d."%(dev,role,port)+base64.b64encode(public).decode())
def pair():
    tag,data=sys.stdin.readline().strip().split(".",1)
    if tag!="%s-%d-%d"%(dev,3-role,port): raise ValueError("ID, role or port mismatch")
    raw=base64.b64decode(data,validate=True)
    if kind=="wstun":
        cert=x509.load_der_x509_certificate(raw)
        if cert.subject.rfc4514_string()!="CN="+dev+"-"+str(3-role): raise ValueError("Certificate name")
        Path("peer").write_bytes(cert.public_bytes(ser.Encoding.PEM))
    else:
        pub=ser.load_der_public_key(raw)
        if kind=="sshtun" and isinstance(pub,ed25519.Ed25519PublicKey):
            Path("peer").write_bytes(pub.public_bytes(ser.Encoding.OpenSSH,ser.PublicFormat.OpenSSH))
        elif kind=="tinc" and isinstance(pub,rsa.RSAPublicKey) and pub.key_size>=3072:
            Path("peer").write_bytes(pub.public_bytes(ser.Encoding.PEM,ser.PublicFormat.PKCS1))
        else: raise ValueError("Invalid key")
def tinc_setup():
    Path("hosts").mkdir(exist_ok=True)
    pub=ser.load_pem_private_key(Path("private").read_bytes(),None).public_key().public_bytes(ser.Encoding.PEM,ser.PublicFormat.PKCS1)
    for r,addr,pubkey in [(role,local,pub),(3-role,peer,Path("peer").read_bytes())]:
        Path("hosts/node%d"%r).write_text(f"Address = {addr}\nPort = {port}\nSubnet = {prefix}{r}/32\nTCPOnly = yes\nCipher = aes-128-cbc\nDigest = sha256\nCompression = 0\n"+pubkey.decode())
    Path("tinc.conf").write_text(f"""Name = node{role}
AddressFamily = ipv4
BindToAddress = {local} {port}
PrivateKeyFile = {Path.cwd()}/private
Interface = {dev}
Mode = router
StrictSubnets = yes
PingInterval = 15
PingTimeout = 10
MaxTimeout = 15
"""+("ConnectTo = node2\n" if role==1 else ""))
    Path("tinc-up").write_text(f'#!/bin/sh\nset -e\nip address add {src}/30 dev {dev}\nip link set {dev} mtu 1400 txqueuelen 1024 up\n')
    Path("tinc-up").chmod(0o700)
    for r,action in [('up','touch'),('down','rm -f')]:
        p=Path(f"hosts/node{3-role}-{r}")
        p.write_text(f"#!/bin/sh\n{action} /run/gtlink-{dev}.ready\n")
        p.chmod(0o700)
def tunnel():
    fd=os.open("/dev/net/tun",os.O_RDWR|os.O_NONBLOCK)
    fcntl.ioctl(fd,0x400454ca,struct.pack("16sH22x",dev.encode(),0x1001|0x8000))
    cmd("ip","address","add",src+"/30","dev",dev)
    cmd("ip","link","set",dev,"mtu","1500","txqueuelen","1024","up")
    return fd
busy=False
async def bridge(send,recv):
    global busy
    if busy: return
    busy=True
    fd=None
    tasks=[]
    try:
        fd=tunnel()
        loop=a.get_running_loop()
        async def wait(read):
            pending=loop.create_future()
            def ready():
                if not pending.done(): pending.set_result(None)
            (loop.add_reader if read else loop.add_writer)(fd,ready)
            try: await pending
            finally: (loop.remove_reader if read else loop.remove_writer)(fd)
        async def out():
            while True:
                batch=bytearray()
                for _ in range(32):
                    try: data=os.read(fd,65535)
                    except BlockingIOError: break
                    if not data: return
                    batch.extend(struct.pack("!H",len(data)))
                    batch.extend(data)
                if batch:
                    await send(bytes(batch))
                    await a.sleep(0)
                else: await wait(True)
        async def incoming():
            buf=bytearray()
            while True:
                block=await recv()
                if not block: return
                if not isinstance(block,bytes): raise ValueError("Expected binary")
                buf.extend(block)
                off=0
                while len(buf)-off>=2:
                    size=struct.unpack_from("!H",buf,off)[0]
                    if not 20<=size<=1500: raise ValueError("Invalid frame")
                    if len(buf)-off<2+size: break
                    pkt=buf[off+2:off+2+size]
                    off+=2+size
                    if pkt[0]>>4!=4 or pkt[12:16]!=socket.inet_aton(dst) or pkt[16:20]!=socket.inet_aton(src): continue
                    while True:
                        try: os.write(fd,pkt); break
                        except BlockingIOError: await wait(False)
                del buf[:off]
        print(dev,src,"connected to",dst,flush=True)
        tasks=[a.create_task(out()),a.create_task(incoming())]
        done,_=await a.wait(tasks,return_when=a.FIRST_COMPLETED)
        for t in done: t.result()
    finally:
        for t in tasks:t.cancel()
        if tasks: await a.gather(*tasks,return_exceptions=True)
        if fd is not None: os.close(fd)
        busy=False
async def ws():
    ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER if role==2 else ssl.PROTOCOL_TLS_CLIENT)
    ctx.minimum_version=ssl.TLSVersion.TLSv1_3
    ctx.check_hostname=False
    ctx.verify_mode=ssl.CERT_REQUIRED
    ctx.load_cert_chain("cert.pem","private")
    ctx.load_verify_locations("peer")
    expected=ssl.PEM_cert_to_DER_cert(Path("peer").read_text())
    from aiohttp import web, ClientSession, TCPConnector, ClientTimeout
    async def session(w):
        await bridge(w.send_bytes,w.receive_bytes)
    if role==2:
        async def handler(request):
            transport=request.transport
            if (request.remote!=peer or transport.get_extra_info("ssl_object").getpeercert(True)!=expected or busy):
                raise web.HTTPForbidden()
            w=web.WebSocketResponse(compress=False,max_msg_size=65536,heartbeat=20)
            await w.prepare(request)
            await session(w)
            return w
        app=web.Application()
        app.router.add_get("/",handler)
        runner=web.AppRunner(app,access_log=None)
        await runner.setup()
        await web.TCPSite(runner,local,port,ssl_context=ctx).start()
        await a.Future()
    else:
        connector=TCPConnector(ssl=ctx,local_addr=(local,0))
        async with ClientSession(connector=connector,timeout=ClientTimeout(total=None,connect=12)) as client:
            async with client.ws_connect(f"wss://{peer}:{port}/",compress=0,max_msg_size=65536,heartbeat=20) as w:
                await session(w)
async def ssh():
    import asyncssh as sshlib
    key=sshlib.read_private_key("private")
    partner=sshlib.read_public_key("peer")
    class Server(sshlib.SSHServer):
        def public_key_auth_supported(self): return True
        def validate_public_key(self,user,k): return user==dev and k==partner
    async def pump(reader,writer):
        async def send(data):
            writer.write(data)
            await writer.drain()
        await bridge(send,lambda: reader.read(65536))
    async def handle(process):
        try:
            if process.get_extra_info("peername")[0]==peer and process.command=="tunnel":
                await pump(process.stdin,process.stdout)
        finally: process.exit(0)
    opts=dict(compression_algs=['none'],keepalive_interval=12,keepalive_count_max=3)
    if role==2:
        server=await sshlib.create_server(Server,local,port,server_host_keys=[key],process_factory=handle,allow_pty=False,encoding=None,window=8388608,login_timeout=15,**opts)
        await server.wait_closed()
    else:
        async with sshlib.connect(peer,port,local_addr=(local,0),username=dev,known_hosts=([partner],[],[]),client_keys=[key],agent_path=None,config=None,**opts) as conn:
            proc=await conn.create_process("tunnel",encoding=None,window=8388608)
            await pump(proc.stdout,proc.stdin)
def main():
    os.umask(0o077)
    op=sys.argv[1]
    if op=="init": identity()
    elif op=="pair":
        pair()
        if kind=="tinc": tinc_setup()
    elif op=="run":
        if kind=="tinc":
            tinc_setup()
            os.execvp("tincd",["tincd","-D","-c",str(Path.cwd()),"--pidfile=/run/gtlink-"+dev+".pid"])
        a.run(ws() if kind=="wstun" else ssh())
    else: raise SystemExit(2)
if __name__=="__main__": main()
PYLINK
}
gt_key() {
  [[ $1 =~ ^(tinc|wstun|sshtun)([1-9][0-9]{0,2})$ ]] && validate_tunnel_id "${BASH_REMATCH[2]}"
}
gt_list() {
  local f key
  for f in "$GT_DIR"/*/meta; do
    [[ -f $f ]] || continue
    key=${f%/meta}; key=${key##*/}
    gt_key "$key" || return 1
    echo "$key"
  done
  return 0
}
gt_map() {
  case "$1" in
    tinc) gt_net=40; gt_base=44000; gt_pkg=tinc ;;
    wstun) gt_net=50; gt_base=45000; gt_pkg=python3-aiohttp ;;
    sshtun) gt_net=70; gt_base=47000; gt_pkg=python3-asyncssh ;;
    *) return 1 ;;
  esac
}
gt_read() {
  gt_key "$1" || return 1
  read -r gt_type gt_id gt_local gt_peer gt_role gt_port < "$GT_DIR/$1/meta" || return 1
  [[ $gt_type$gt_id == "$1" && $gt_role == [12] ]] && gt_map "$gt_type" && validate_tunnel_id "$gt_id" &&
    validate_ipv4 "$gt_local" && validate_ipv4 "$gt_peer" && validate_port "$gt_port" || return 1
  gt_src=10.$gt_net.$gt_id.$gt_role
  gt_dst=10.$gt_net.$gt_id.$((3-gt_role))
}
gt_rules() {
  gt_read "$1" || return 1
  if [[ $gt_role == 2 ]]; then
    fw_rule "$1" INPUT -p tcp -s "$gt_peer" -d "$gt_local" --dport "$gt_port" || return 1
  else
    fw_rule "$1" OUTPUT -p tcp -s "$gt_local" -d "$gt_peer" --dport "$gt_port" || return 1
  fi
  inner_rules "$1" "$gt_dst"
}
gt_service() {
  local INSTALL_BIN=$GT_HELPER unit=/etc/systemd/system/gretun-link@.service tmp
  install_manager_binary || return 1
  tmp=$(mktemp "$unit.XXXXXXXX") || return 1
  cat > "$tmp" <<UNIT || return 1
[Unit]
Description=GRE-TUN point-to-point %i
Wants=network-online.target
After=network-online.target ufw.service
StartLimitIntervalSec=0
[Service]
Type=simple
WorkingDirectory=$GT_DIR/%i
ExecStartPre=/bin/bash $GT_HELPER --link-fw %i
ExecStart=/usr/bin/python3 -I -u engine.py run
ExecStopPost=/bin/rm -f /run/gtlink-%i.ready
Restart=always
RestartSec=3
TimeoutStopSec=10
NoNewPrivileges=yes
PrivateTmp=yes
ProtectHome=yes
UMask=0077
[Install]
WantedBy=multi-user.target
UNIT
  chmod 644 "$tmp" && mv -f "$tmp" "$unit" && systemctl daemon-reload
}
gt_remove() (
  local key=$1 svc=gretun-link@$1.service
  gt_read "$key" || exit 1
  systemctl disable --now "$svc" || exit 1
  fw_remove "$key" || exit 1
  [[ ! -L $GT_DIR/$key && -f $GT_DIR/$key/engine.py ]] || exit 1
  rm -rf -- "$GT_DIR/$key"
)
gt_deps() {
  local pkg
  local -a missing=()
  for pkg in python3-cryptography iproute2 iptables "$gt_pkg"; do
    [[ $(dpkg-query -W -f='${Status}' "$pkg" 2>/dev/null) == "install ok installed" ]] || missing+=("$pkg")
  done
  if (( ${#missing[@]} )); then
    info_msg "Installing ${missing[*]}"
    DEBIAN_FRONTEND=noninteractive apt-get -o Acquire::IndexTargets::deb::DEP-11::DefaultEnabled=false update &&
    DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends "${missing[@]}" || return 1
  fi
  case $gt_pkg in
    tinc) command -v tincd >/dev/null ;;
    python3-aiohttp) /usr/bin/python3 -I -c 'from aiohttp import web' ;;
    python3-asyncssh) /usr/bin/python3 -I -c 'import asyncssh' ;;
  esac
}
gt_config() (
  local type=$1 n=$2 key=$1$2 dir=$GT_DIR/$1$2 svc=gretun-link@$1$2.service tmp='' code p
  gt_key "$key" && gt_map "$type" || exit 1
  [[ -c /dev/net/tun ]] || { err_msg "Enable /dev/net/tun"; exit 1; }
  gt_deps || exit 1
  umask 077
  install -d -m 700 "$GT_DIR" || exit 1
  if [[ -f $dir/meta ]]; then
    gt_read "$key" || exit 1
    echo "$key | $gt_src -> $gt_dst | TCP $gt_port"
    echo "Local public code:"; cat "$dir/code"; echo
    confirm_yes "Keep keys and IPs and restart only $key?" || exit 99
    gt_service || exit 1
    gt_engine > "$dir/engine.new" && mv -f "$dir/engine.new" "$dir/engine.py" || exit 1
  else
    info_msg "Open both terminals. Use matching type, ID and port. Copy only public codes."
    prompt_role || exit $?
    prompt_local_tunnel_ip || exit $?
    prompt_remote_public_ip || exit $?
    ui_read "TCP port on both sides [$((gt_base+n)), 00=back]: " p || exit 99
    [[ $p != 00 ]] || exit 99
    p=${p:-$((gt_base+n))}
    validate_port "$p" && ((p>=1024)) || { err_msg "Use port 1024-65535"; exit 1; }
    if [[ -e $dir || -e /sys/class/net/$key || $LOCAL_PUBLIC_IP == "$REMOTE_PUBLIC_IP" ]]; then
      err_msg "Invalid peer or slot already used"; exit 1
    fi
    if [[ $ROLE == 2 || $type == tinc ]]; then
      [[ -z $(ss -H -ltn "sport = :$p") ]] || { err_msg "TCP port busy"; exit 1; }
    fi
    if [[ $type == tinc && -n $(ss -H -uan "sport = :$p") ]]; then err_msg "tinc requires a free local UDP socket too"; exit 1; fi
    /usr/bin/python3 -I - "$gt_net" "$n" "$LOCAL_PUBLIC_IP" <<'PYNET' || exit 1
import json,ipaddress,subprocess as sp,sys
def ip(*args):return json.loads(sp.check_output(["ip","-4","-j",*args]))
net=ipaddress.ip_network("10.%s.%s.0/30"%tuple(sys.argv[1:3]))
if not any(x.get("local")==sys.argv[3] for d in ip("addr","show") for x in d["addr_info"]):sys.exit("Local IP not assigned")
for r in ip("route","show","table","all"):
    dst=r.get("dst","default")
    if dst!="default" and net.overlaps(ipaddress.ip_network(dst,strict=False)):sys.exit("Subnet conflict: "+dst)
PYNET
    tmp=$(mktemp -d "$GT_DIR/.new.XXXXXXXX") || exit 1
    trap 'if [[ -n $tmp ]]; then rm -rf -- "$tmp"; fi' EXIT
    printf '%s %s %s %s %s %s\n' "$type" "$n" "$LOCAL_PUBLIC_IP" "$REMOTE_PUBLIC_IP" "$ROLE" "$p" > "$tmp/meta" || exit 1
    gt_engine > "$tmp/engine.py" || exit 1
    (cd "$tmp" && /usr/bin/python3 -I engine.py init) || exit 1
    echo "Local public code (copy this line to the other terminal):"
    cat "$tmp/code"; echo
    while true; do
      ui_read "Paste peer public code (00=back): " code || exit 99
      [[ $code != 00 ]] || exit 99
      if (cd "$tmp" && /usr/bin/python3 -I engine.py pair <<< "$code" 2>pair.log); then break; fi
      tail -1 "$tmp/pair.log"
      err_msg "Check code, type, role, ID and port"
    done
    rm -f "$tmp/pair.log"
    gt_service && mv -T "$tmp" "$dir" || exit 1
    tmp=''
  fi
  gt_read "$key" || exit 1
  systemctl enable "$svc" && systemctl restart "$svc" || { err_msg "Check journalctl -u $svc"; exit 1; }
  sleep 1
  if ! systemctl is-active --quiet "$svc"; then journalctl -u "$svc" -n 10 --no-pager; exit 1; fi
  ok_msg "Service started: $key | $gt_src -> $gt_dst | TCP $gt_port"
  info_msg "After pairing, verify via menu 4. Logs: menu 7 > 7."
)
gt_diag() {
  local row dev
  build_tunnel_inventory && print_tunnel_inventory || return 1
  ui_read "TCP link row (00=back): " row || return 99
  [[ $row != 00 ]] || return 99
  [[ $row =~ ^[1-9][0-9]{0,3}$ ]] || return 1
  dev=${INV_IFACE[row-1]:-}
  gt_key "$dev" || { err_msg "Choose tinc, WSS or SSH"; return 1; }
  ip -s link show "$dev" || true
  journalctl -u "gretun-link@$dev.service" -n 25 --no-pager
}

# Shared tunnel inventory and selection
declare -a INV_TYPE INV_ID INV_IFACE INV_LOCAL INV_TARGET INV_LOCAL_PUBLIC INV_REMOTE_PUBLIC INV_STATE INV_DESC
build_tunnel_inventory() {
  local TUNNEL_TYPE TUNNEL_ID TUN_IFACE TUN_KEY ROLE SERVER_ROLE LOCAL_PUBLIC_IP REMOTE_PUBLIC_IP
  local GRE_MTU GREPLUS_MANUAL_MTU GREPLUS_QUEUE GREPLUS_VERIFIED LOCAL_GRE_IP REMOTE_GRE_IP LOCAL_GREPLUS_IP REMOTE_GREPLUS_IP GREPLUS_MTU GREPLUS_TUN_KEY GREPLUS_TXQUEUELEN
  local WG_IFACE LOCAL_WG_IP REMOTE_WG_IP LOCAL_WG_PORT REMOTE_WG_PORT WG_REMOTE_PORT_CONFIRMED WG_ENDPOINT_MODE WG_ENDPOINT_IP
  local WG_TRANSPORT_IFACE WG_MTU REMOTE_WG_PUBLIC_KEY WG_PENDING EXTRA_ALLOWED_IPS
  local WG_CONFIG_FILE WG_PRIVATE_KEY_FILE WG_PUBLIC_KEY_FILE
  INV_TYPE=(); INV_ID=(); INV_IFACE=(); INV_LOCAL=(); INV_TARGET=(); INV_LOCAL_PUBLIC=(); INV_REMOTE_PUBLIC=(); INV_STATE=(); INV_DESC=()
  local ids id ifc local_ip target local_pub remote_pub state desc
  ids="$(gre_collect_ids || true)"
  while IFS= read -r id; do
    [ -n "$id" ] || continue
    ifc="$(gre_iface "$id")"
    local_ip=""; target=""; local_pub=""; remote_pub=""; desc="Normal GRE"
    if gre_load_config "$id"; then
      local_ip="${LOCAL_GRE_IP:-}"
      target="${REMOTE_GRE_IP:-}"
      local_pub="${LOCAL_PUBLIC_IP:-}"
      remote_pub="${REMOTE_PUBLIC_IP:-}"
      if [ -z "$target" ] && [ -n "${ROLE:-}" ]; then
        target="$(gre_remote_inner_ip_for_role "$id" "$ROLE")"
      fi
    fi
    if tunnel_iface_is_up "$ifc"; then state="active"; else state="inactive"; fi
    INV_TYPE+=("gre"); INV_ID+=("$id"); INV_IFACE+=("$ifc"); INV_LOCAL+=("$local_ip"); INV_TARGET+=("$target"); INV_LOCAL_PUBLIC+=("$local_pub"); INV_REMOTE_PUBLIC+=("$remote_pub"); INV_STATE+=("$state"); INV_DESC+=("$desc")
  done <<< "$ids"
  ids="$(greplus_collect_ids || true)"
  while IFS= read -r id; do
    [ -n "$id" ] || continue
    ifc="$(greplus_iface "$id")"
    local_ip=""; target=""; local_pub=""; remote_pub=""; desc="GRE Plus"
    if legacy_moi "$id"; then
      desc=MOI-old
      load_values "$(greplus_config_file "$id")" || return 1
      local_ip="$LOCAL_GREPLUS_IP"; target="$REMOTE_GREPLUS_IP"; local_pub="$LOCAL_PUBLIC_IP"; remote_pub="$REMOTE_PUBLIC_IP"
    elif greplus_load_config "$id"; then
      local_ip="${LOCAL_GREPLUS_IP:-}"
      target="${REMOTE_GREPLUS_IP:-}"
      local_pub="${LOCAL_PUBLIC_IP:-}"
      remote_pub="${REMOTE_PUBLIC_IP:-}"
    fi
    if tunnel_iface_is_up "$ifc"; then state="active"; else state="inactive"; fi
    INV_TYPE+=("greplus"); INV_ID+=("$id"); INV_IFACE+=("$ifc"); INV_LOCAL+=("$local_ip"); INV_TARGET+=("$target"); INV_LOCAL_PUBLIC+=("$local_pub"); INV_REMOTE_PUBLIC+=("$remote_pub"); INV_STATE+=("$state"); INV_DESC+=("$desc")
  done <<< "$ids"
  ids="$(wg_collect_ids || true)"
  while IFS= read -r id; do
    [ -n "$id" ] || continue
    ifc="$(wg_iface_name "$id")"
    local_ip=""; target=""; local_pub=""; remote_pub=""; desc="WireGuard"
    if wg_load_meta "$id"; then
      local_ip="${LOCAL_WG_IP:-}"
      target="${REMOTE_WG_IP:-}"
      local_pub="${LOCAL_PUBLIC_IP:-}"
      remote_pub="${REMOTE_PUBLIC_IP:-${WG_ENDPOINT_IP:-}}"
      if [ -z "${REMOTE_WG_PUBLIC_KEY:-}" ]; then desc="WireGuard/PENDING"; fi
    fi
    if [ "$desc" = "WireGuard/PENDING" ]; then state="pending-key"
    elif tunnel_iface_is_up "$ifc"; then state="active"; else state="inactive"; fi
    INV_TYPE+=("wireguard"); INV_ID+=("$id"); INV_IFACE+=("$ifc"); INV_LOCAL+=("$local_ip"); INV_TARGET+=("$target"); INV_LOCAL_PUBLIC+=("$local_pub"); INV_REMOTE_PUBLIC+=("$remote_pub"); INV_STATE+=("$state"); INV_DESC+=("$desc")
  done <<< "$ids"
  local link gt_type gt_id gt_src gt_dst gt_local gt_peer gt_role gt_port gt_net gt_base gt_pkg
  ids=$(gt_list) || return 1
  for link in $ids; do
    gt_read "$link" || return 1
    state=pending
    if ! systemctl is-active --quiet "gretun-link@$link.service"; then state=inactive
    elif tunnel_iface_is_up "$link" && [[ $gt_type != tinc || -f /run/gtlink-$link.ready ]]; then state=active; fi
    INV_TYPE+=("$gt_type"); INV_ID+=("$gt_id"); INV_IFACE+=("$link")
    INV_LOCAL+=("$gt_src"); INV_TARGET+=("$gt_dst")
    INV_LOCAL_PUBLIC+=("$gt_local"); INV_REMOTE_PUBLIC+=("$gt_peer")
    INV_STATE+=("$state"); INV_DESC+=("$gt_type")
  done
  local vx_local vx_peer vx_role vx_port vx_src vx_dst vx_mtu vx_tag vx_q
  ids=$(vx_ids) || return 1
  for id in $ids; do
    vx_read "$id" || { err_msg "Invalid VXLAN Plus metadata: $id"; return 1; }
    state=inactive
    if tunnel_iface_is_up "vxplus$id" && vx_owned "vxplus$id"; then state=active; fi
    INV_TYPE+=(vxplus); INV_ID+=("$id"); INV_IFACE+=("vxplus$id")
    INV_LOCAL+=("$vx_src"); INV_TARGET+=("$vx_dst")
    INV_LOCAL_PUBLIC+=("$vx_local"); INV_REMOTE_PUBLIC+=("$vx_peer")
    INV_STATE+=("$state"); INV_DESC+=("VXLAN Plus")
  done
  inventory_sort
}
# Reorder every field using one permutation. Selection always uses the view's row.
inventory_sort() {
  local field i order_text
  local -a order=() sorted=()
  (( ${#INV_ID[@]} > 1 )) || return 0
  order_text=$(
    for i in "${!INV_ID[@]}"; do
      printf '%s %s %s %s\n' "${INV_ID[i]}" "${INV_TYPE[i]}" "$i" "${INV_REMOTE_PUBLIC[i]:--}"
    done | LC_ALL=C sort -k1,1n -k2,2 -k3,3n |
      awk '{peer=$4; if(peer=="-" || peer=="") peer="unknown-" $3
            if(!(peer in rank)) rank[peer]=++groups
            print rank[peer], NR, $3}' |
      sort -k1,1n -k2,2n | cut -d' ' -f3
  ) || return 1
  mapfile -t order <<< "$order_text"
  (( ${#order[@]} == ${#INV_ID[@]} )) || return 1
  for field in INV_TYPE INV_ID INV_IFACE INV_LOCAL INV_TARGET INV_LOCAL_PUBLIC INV_REMOTE_PUBLIC INV_STATE INV_DESC; do
    local -n values="$field"
    sorted=()
    for i in "${order[@]}"; do sorted+=("${values[i]}"); done
    values=("${sorted[@]}")
  done
}
print_tunnel_inventory() {
  local mode=${1:-full} width i row peer last='' label tint state ink n=0 src dst
  local -a rows=()
  (( ${#INV_ID[@]} )) || { warn_msg "No saved tunnels."; return 1; }
  if (( $# )); then shift; fi
  rows=("$@")
  if (( ! ${#rows[@]} )); then
    for i in "${!INV_ID[@]}"; do rows+=("$((i+1))"); done
  fi
  width=$(ui_width)
  printf '%b[Row]%b  Select    %b#ID  Tunnel ID%b\n' "$C_BOLD$C_YELLOW" "$C_RESET" "$C_DIM" "$C_RESET"
  for row in "${rows[@]}"; do
    i=$((row-1))
    peer=${INV_REMOTE_PUBLIC[i]:--}
    if [[ $peer != "$last" || $peer == - ]]; then
      [[ $peer != - ]] || peer="Unknown peer (${INV_IFACE[i]})"
      printf '\n%bRemote  %b%s%b\n' "$C_CYAN" "$C_BOLD" "$peer" "$C_RESET"
      last=$peer
    fi
    case ${INV_TYPE[i]} in
      gre) label=GRE; tint=$C_WHITE ;;
      greplus) label='GRE Plus'; tint=$C_BLUE ;;
      tinc) label=tinc; tint=$C_MAGENTA ;;
      wstun) label=WSS; tint=$C_BLUE ;;
      sshtun) label=SSH; tint=$C_GREEN ;;
      vxplus) label='VX Plus'; tint=$C_CYAN ;;
      wireguard) label=WireGuard; tint=$C_GREEN ;;
      *) label=${INV_TYPE[i]}; tint=$C_WHITE ;;
    esac
    if [[ ${INV_DESC[i]} == MOI-old ]]; then label=MOI-old; tint=$C_YELLOW; fi
    state=${INV_STATE[i]^^}
    # Speed test results follow the selected rows, including skipped tests.
    if [[ $mode == speed ]]; then state=${results[n]:-NOT-RUN}; fi
    n=$((n+1))
    case $state in
      ACTIVE) state=UP; ink=$C_GREEN ;;
      INACTIVE) state=DOWN; ink=$C_RED ;;
      OK) ink=$C_GREEN ;;
      NO-LINK|SA-ERROR|FAILED*) ink=$C_RED ;;
      *) ink=$C_YELLOW ;;
    esac
    src=${INV_LOCAL[i]%%/*}; dst=${INV_TARGET[i]%%/*}
    if ((width < 54)); then
      printf '%b[%s]%b %b%s%b %b#%s%b %s ' "$C_BOLD$C_YELLOW" "$row" "$C_RESET" "$tint" "$label" "$C_RESET" "$C_DIM" "${INV_ID[i]}" "$C_RESET" "${dst:--}"
    else
      printf '%b%-6s%b%b%-10s%b%b%-5s%b' "$C_BOLD$C_YELLOW" "[$row]" "$C_RESET" "$tint" "$label" "$C_RESET" "$C_DIM" "#${INV_ID[i]}" "$C_RESET"
      if [[ $mode != ping ]]; then
        if ((width >= 110)); then printf '%b%-16s%b' "$C_DIM" "${INV_LOCAL_PUBLIC[i]:--}" "$C_RESET"; fi
        if ((width >= 94)); then printf '%-16s' "${INV_IFACE[i]}"; fi
        if ((width >= 71)); then printf '%b%15s -> %b' "$C_DIM" "${src:--}" "$C_RESET"; fi
      fi
      printf '%-16s' "${dst:--}"
    fi
    printf '%b%s%b\n' "$ink" "$state" "$C_RESET"
  done
  ui_line
}
remove_inventory_item() {
  local index="$1"
  local i=$((index - 1))
  local type="${INV_TYPE[$i]}"
  local id="${INV_ID[$i]}"
  case "$type" in
    gre) gre_remove_one_tunnel "$id" ;;
    greplus) greplus_remove_one_tunnel "$id" ;;
    tinc|wstun|sshtun) gt_remove "$type$id" ;;
    vxplus) vx_remove "$id" ;;
    wireguard) wg_remove_one_tunnel "$id" ;;
  esac
}

# Return 0 if the current selected row list contains a tunnel by type/id.
selection_has_type_id() {
  local want_type="$1"
  local want_id="$2"
  shift 2
  local idx i
  for idx in "$@"; do
    i=$((idx - 1))
    [ "${INV_TYPE[$i]:-}" = "$want_type" ] && [ "${INV_ID[$i]:-}" = "$want_id" ] && return 0
  done
  return 1
}
# Return 0 if WireGuard tunnel <wg_id> uses the selected transport tunnel.
wg_uses_transport_tunnel() (
  local wg_id="$1"
  local transport_type="$2"
  local transport_id="$3"
  local expected_ifc=""
  wg_load_meta "$wg_id" || return 1
  case "$transport_type" in
    gre)
      expected_ifc="$(gre_iface "$transport_id")"
      [ "${WG_ENDPOINT_MODE:-}" = "gre" ] || return 1
      ;;
    greplus)
      expected_ifc="$(greplus_iface "$transport_id")"
      [ "${WG_ENDPOINT_MODE:-}" = "greplus" ] || return 1
      ;;
    *)
      return 1
      ;;
  esac
  # Normal case: transport interface is saved explicitly.
  if [ -n "${WG_TRANSPORT_IFACE:-}" ] && [ "${WG_TRANSPORT_IFACE}" = "$expected_ifc" ]; then
    return 0
  fi
  [ -z "${WG_TRANSPORT_IFACE:-}" ] || return 1
  # Backward compatibility: older metadata may only use same-number transport.
  [ "$wg_id" = "$transport_id" ]
)
# Prevent accidental removal of a GRE transport that still has WireGuard on top.
# This avoids the common "I removed one tunnel and the others stopped" case.
remove_selection_dependency_guard() {
  local -a selected=("$@")
  local idx i type id wg_ids wg_id blocked=0
  for idx in "${selected[@]}"; do
    i=$((idx - 1))
    type="${INV_TYPE[$i]:-}"
    id="${INV_ID[$i]:-}"
    case "$type" in
      gre|greplus)
        wg_ids="$(wg_collect_ids || true)"
        while IFS= read -r wg_id; do
          [ -n "$wg_id" ] || continue
          if wg_uses_transport_tunnel "$wg_id" "$type" "$id"; then
            if ! selection_has_type_id "wireguard" "$wg_id" "${selected[@]}"; then
              warn_msg "Cannot remove $type tunnel $id alone: WireGuard tunnel $wg_id is using it as transport."
              echo "  Select the WireGuard tunnel row too, or remove/change that WireGuard tunnel first."
              blocked=1
            fi
          fi
        done <<< "$wg_ids"
        ;;
    esac
  done
  [ "$blocked" -eq 0 ]
}
gre_apply_firewall_rules() (
  local id="$1"
  local ifc
  validate_tunnel_id "$id" || return 1
  gre_load_config "$id" || return 1
  ifc="$(gre_iface "$id")"
  enable_ip_forward && link_rules "$ifc" "$REMOTE_GRE_IP"
)
# After deleting selected tunnels, re-apply firewall rules and revive only remaining tunnels
# that are enabled but inactive. Active tunnels are not restarted.
heal_remaining_tunnels_after_remove() {
  local ids id ifc svc
  echo
  echo -e "${C_CYAN}Re-checking remaining tunnels and re-applying firewall rules...${C_RESET}"
  ids="$(gre_collect_ids || true)"
  while IFS= read -r id; do
    [ -n "$id" ] || continue
    if gre_load_config "$id"; then
      ifc="$(gre_iface "$id")"
      gre_apply_firewall_rules "$id" || true
      svc="$(gre_service_name "$id")"
      if command -v systemctl >/dev/null 2>&1 && systemctl is-enabled --quiet "$svc" 2>/dev/null && ! ip link show "$ifc" >/dev/null 2>&1; then
        warn_msg "Remaining GRE tunnel $id is enabled but inactive; restarting only this tunnel."
        systemctl restart "$svc" 2>/dev/null || gre_service_start "$id" || true
      fi
    fi
  done <<< "$ids"
  ids="$(greplus_collect_ids || true)"
  while IFS= read -r id; do
    [ -n "$id" ] || continue
    if greplus_load_config "$id"; then
      ifc="$(greplus_iface "$id")"
      greplus_apply_firewall "$id" || true
      svc="$(greplus_service_name "$id")"
      if command -v systemctl >/dev/null 2>&1 && systemctl is-enabled --quiet "$svc" 2>/dev/null && ! ip link show "$ifc" >/dev/null 2>&1; then
        warn_msg "Remaining GRE Plus tunnel $id is enabled but inactive; restarting only this tunnel."
        systemctl restart "$svc" 2>/dev/null || greplus_create_tunnel 0 || true
      fi
    fi
  done <<< "$ids"
  ids="$(wg_collect_ids || true)"
  while IFS= read -r id; do
    [ -n "$id" ] || continue
    if wg_load_meta "$id"; then
      ifc="$(wg_iface_name "$id")"
      wg_apply_firewall_rules "$id" >/dev/null 2>&1 || true
      svc="$(wg_service_name "$id")"
      if [ -n "${REMOTE_WG_PUBLIC_KEY:-}" ] && command -v systemctl >/dev/null 2>&1 && systemctl is-enabled --quiet "$svc" 2>/dev/null && ! ip link show "$ifc" >/dev/null 2>&1; then
        warn_msg "Remaining WireGuard tunnel $id is enabled but inactive; restarting only this tunnel."
        systemctl restart "$svc" 2>/dev/null || true
      fi
    fi
  done <<< "$ids"
  ok_msg "Remaining tunnel firewall/health check finished."
}
saved_update() (
  local type="$1" id="$2" file="$3" digest="$4"
  [[ $(sha256sum "$file") == "$digest" ]] || { err_msg "Config changed"; return 1; }
  case "$type" in
    gre) gre_load_config "$id" && safe_gre_edit gre ;;
    wireguard)
      wg_load_meta "$id" || return 1
      [[ -n $REMOTE_WG_PUBLIC_KEY ]] || { err_msg "Pending key. Use option 3 to complete setup."; return 1; }
      case "$WG_ENDPOINT_MODE" in
        gre|greplus) WG_MTU="$(wg_mtu_for_gre "$id")" || return 1 ;;
        public) WG_MTU="${WG_MTU:-1420}" ;;
        *) err_msg "Unsupported legacy endpoint"; return 1 ;;
      esac
      wg_commit_and_start "$id" ;;
  esac
)
menu_config_tunnel() (
  show_header "Create / Update Tunnel"
  ask_tunnel_type || return $?
  prompt_tunnel_id "Tunnel number [1-254, 00=back]: " || return $?
  if [[ $SELECTED_TUNNEL_TYPE == vxplus ]]; then
    run_maintenance_action vx_config "$TUNNEL_ID"
    return $?
  fi
  if [[ $SELECTED_TUNNEL_TYPE =~ ^(tinc|wstun|sshtun)$ ]]; then
    run_maintenance_action gt_config "$SELECTED_TUNNEL_TYPE" "$TUNNEL_ID"
    return $?
  fi
  local id="$TUNNEL_ID" type="$SELECTED_TUNNEL_TYPE" file digest choice policy edit_action=new
  case "$type" in
    gre) file="$(gre_config_file "$id")"
      if [[ $id == 1 && ! -f $file && -f $GRE_LEGACY_CONF_FILE ]]; then file="$GRE_LEGACY_CONF_FILE"; fi ;;
    greplus) file="$(greplus_config_file "$id")" ;;
    wireguard) file="$(wg_meta_file "$id")" ;;
  esac
  if [[ -f $file ]]; then
    digest="$(sha256sum "$file")" || return 1
    echo "Saved $type tunnel $id"
    ui_option 1 "Update and keep role and IPs"
    ui_option 2 "Recreate (interrupts traffic)" "$C_YELLOW"
    [[ $type != wireguard ]] || ui_option 3 "Edit peer or complete pending setup"
    ui_read "Choose [00=back]: " choice || return 99
    case "$choice" in
      1)
        if [[ $type == greplus ]]; then
          echo "1) Low latency (FQ-CoDel)   2) Throughput (fq)   3) Keep current queue"
          echo "Changing queue can drop queued packets. MTU will be tested automatically."
          ui_read "Profile [Enter=1, 00=back]: " policy || return 99
          case "${policy:-1}" in 1) policy=latency ;; 2) policy=throughput ;; 3) policy=keep ;; *) return 99 ;; esac
          run_maintenance_action gp_live_update "$id" "$digest" "$policy"
          return $?
        fi
        confirm_yes "Reapply saved settings and restart $type $id?" || return 99
        run_maintenance_action saved_update "$type" "$id" "$file" "$digest"
        return $? ;;
      2) edit_action=recreate
        confirm_yes "Recreate $type $id? Active traffic will be interrupted." || return 99 ;;
      3) [[ $type == wireguard ]] || return 99; edit_action=edit ;;
      *) return 99 ;;
    esac
  fi
  case "$type" in
    gre) gre_menu_config_tunnel ;;
    wireguard) wg_menu_config_tunnel ;;
    greplus) greplus_menu_config_tunnel ;;
  esac
)

remove_tun() {
  show_header "Remove Tunnel"
  build_tunnel_inventory || return 1
  print_tunnel_inventory full || return 1
  echo "Enter [Row] numbers only, e.g. 1,3.  00 Back"
  warn_msg "Type ALL to remove all tunnels."
  local selected idx i phase failures=0
  ui_read "Rows to remove: " selected || return 99
  if is_main_menu_token "$selected"; then return_main_msg; return 99; fi
  if [[ $selected == ALL ]]; then
    echo
    echo -e "${C_RED}${C_BOLD}WARNING:${C_RESET} this will remove ALL managed GRE, GRE Plus, VXLAN Plus, WireGuard, tinc, WSS and SSH tunnels."
    if ! confirm_yes "Are you sure?"; then
      echo "Cancelled."
      return
    fi
    local ids id
    # Remove WireGuard first because it may depend on GRE or GRE Plus.
    ids="$(wg_collect_ids || true)"
    while IFS= read -r id; do [ -n "$id" ] || continue; wg_remove_one_tunnel "$id" || return 1; done <<< "$ids"
    ids="$(greplus_collect_ids || true)"
    while IFS= read -r id; do [ -n "$id" ] || continue; greplus_remove_one_tunnel "$id" || return 1; done <<< "$ids"
    ids="$(gre_collect_ids || true)"
    while IFS= read -r id; do [ -n "$id" ] || continue; gre_remove_one_tunnel "$id" || return 1; done <<< "$ids"
    for id in $(gt_list); do gt_remove "$id" || return 1; done
    for id in $(vx_ids); do vx_remove "$id" || return 1; done
    ok_msg "All tunnels removed."
    return
  fi
  local -a SELECTED_ROWS=()
  [[ $selected != 0 ]] || { err_msg "Select individual rows."; return 1; }
  parse_tunnel_rows "$selected" "${#INV_ID[@]}" safe || return 1
  if ! remove_selection_dependency_guard "${SELECTED_ROWS[@]}"; then
    echo
    err_msg "Removal stopped to avoid breaking dependent tunnels."
    echo "Tip: if you really want to remove the transport tunnel too, select its WireGuard row together with it."
    return 1
  fi
  echo
  printf '%bREMOVE  %s selected%b\n' "$C_BOLD$C_RED" "${#SELECTED_ROWS[@]}" "$C_RESET"
  print_tunnel_inventory confirm "${SELECTED_ROWS[@]}" || return 1
  if ! confirm_yes "Remove selected tunnel(s) completely?"; then
    echo "Cancelled."
    return
  fi
  # Remove in dependency-safe order: WireGuard before its GRE transport.
  for phase in wireguard greplus gre tinc wstun sshtun vxplus; do
    for idx in "${SELECTED_ROWS[@]}"; do
      i=$((idx - 1))
      if [ "${INV_TYPE[$i]}" = "$phase" ]; then
        echo
        echo -e "${C_CYAN}Removing row $idx: ${INV_TYPE[$i]} ${INV_ID[$i]} (${INV_IFACE[$i]})${C_RESET}"
        if ! remove_inventory_item "$idx"; then
          failures=$((failures+1))
          warn_msg "Could not fully remove row $idx (${INV_TYPE[$i]} ${INV_ID[$i]}). Continue with the next selected tunnel."
        fi
      fi
    done
  done
  heal_remaining_tunnels_after_remove || true
  ((failures==0)) || { err_msg "$failures removals failed"; return 1; }
  ok_msg "Selected tunnel removal finished."
}
list_saved_tunnels() {
  show_header "Saved / Active Tunnels"
  build_tunnel_inventory && print_tunnel_inventory full || return 1
  echo "UP: link up. Use Ping to verify connectivity."
  echo "Use menu 4 to check reachability."
}

parse_tunnel_rows() {
  local raw="${1:-}" count="${2:-0}" token number
  local -a tokens=()
  local -A seen=()
  SELECTED_ROWS=()
  raw="${raw//,/ }"
  read -r -a tokens <<< "$raw"
  [ "${#tokens[@]}" -gt 0 ] && [ "$count" -gt 0 ] || { err_msg "No tunnel rows selected."; return 1; }
  if [[ ${3:-} != safe && ${#tokens[@]} == 1 && ${tokens[0]} == 0 ]]; then
    for ((number=1;number<=count;number++)); do SELECTED_ROWS+=("$number"); done
    return 0
  fi
  for token in "${tokens[@]}"; do
    [[ "$token" =~ ^[0-9]{1,9}$ ]] || { SELECTED_ROWS=(); err_msg "Invalid row: $token"; return 1; }
    number="$((10#$token))"
    [ "$number" -ge 1 ] && [ "$number" -le "$count" ] || {
      SELECTED_ROWS=(); err_msg "Row $token is outside the list. Check the row number."; return 1;
    }
    if [ -z "${seen[$number]+x}" ]; then
      seen[$number]=1
    fi
  done
  for ((number=1;number<=count;number++)); do
    if [[ -n ${seen[$number]+x} ]]; then SELECTED_ROWS+=("$number"); fi
  done
}
speed_test_restore_int_trap() {
  local saved="${1:-}"
  trap - INT
  if [ -n "$saved" ]; then eval "$saved"; fi
}
speed_test_outside_server() (
  local rc=0 saved_int interrupted=0
  # One listener accepts every tunnel address; do not bind to a single tunnel.
  local test_owner="test-$BASHPID"
  trap 'fw_remove "$test_owner" || warn_msg "Check test rules"' EXIT
  iperf3_prepare_firewall "$test_owner" || return 1
  echo "Outside speed-test server: listening on all IPv4 addresses, TCP port 5201."
  echo "It remains running after each Iran test. Other Iran servers can test in turn."
  echo "Close it yourself with Ctrl+C when all tests are finished. Keep this SSH window open."
  echo "Command: iperf3 -s -4 -p 5201"
  saved_int="$(trap -p INT)"
  trap 'interrupted=1' INT
  if iperf3 -s -4 -p 5201; then :; else rc=$?; fi
  speed_test_restore_int_trap "$saved_int"
  if [ "$interrupted" -eq 1 ] || [ "$rc" -eq 130 ]; then
    info_msg "Outside speed-test server closed manually. Returning to the menu."
    return 0
  elif [ "$rc" -ne 0 ]; then
    err_msg "iperf3 server stopped with status $rc. Check whether port 5201 is already in use."
    return "$rc"
  fi
  info_msg "Outside speed-test server stopped."
)
cpu_snapshot() {
  local name u n k idle io irq soft steal rest
  read -r name u n k idle io irq soft steal rest < /proc/stat || return 1
  echo "$((u+n+k+idle+io+irq+soft+steal)) $((u+n+k+irq+soft)) $steal"
}
loaded_test() (
  local dev=$1 peer=$2 seconds=$3 log pid="" a b c x y z rc=0
  shift 3
  log="$(mktemp)" || return 1
  trap 'if [[ -n $pid ]]; then kill "$pid" 2>/dev/null || :; wait "$pid" 2>/dev/null || :; fi; rm -f "$log"' EXIT
  trap 'exit 130' INT TERM HUP
  read -r a b c < <(cpu_snapshot) || return 1
  LC_ALL=C ping -4 -n -I "$dev" -i 0.2 -w "$seconds" -W 1 "$peer" > "$log" 2>/dev/null &
  pid=$!
  timeout --signal=INT --kill-after=5s "$((seconds+20))s" "$@" || rc=$?
  read -r x y z < <(cpu_snapshot) || return 1
  if ((rc!=0)); then return "$rc"; fi
  wait "$pid" || :
  pid=""
  LC_ALL=C awk -v total="$((x-a))" -v busy="$((y-b))" -v steal="$((z-c))" '
    /time[=<]/ {sub(/^.*time[=<]/,""); v=$1+0; if(n){d=v-last; j+=d<0?-d:d} last=v; sum+=v;n++}
    /packets transmitted/ {sent=$1+0}
    END {
      if(n>1 && sent>0) printf "Under load: RTT %.2f ms | mean absolute RTT change %.2f ms | ICMP loss %.1f%%\n",sum/n,j/(n-1),100*(sent-n)/sent
      else print "Insufficient ICMP data for loaded RTT"
      if(total>0) printf "Whole host: CPU busy %.1f%% | steal %.1f%%\n",busy*100/total,steal*100/total
    }' "$log"
)
tunnel_speed_test_menu() {
  show_header "Tunnel Throughput Speed Test"
  local role selected duration row idx ifc local_ip target rc saved_int interrupted=0
  local ok=0 failed=0 skipped=0 completed=0
  local -a SELECTED_ROWS=() results=() connect_options=() command=()
  ui_group "Server role"
  ui_option 1 "Iran / run tests"
  ui_option 2 "Kharej / start test server"
  ui_read "Choose [1-2] (00=menu): " role || return 99
  if is_main_menu_token "$role"; then return_main_msg; return 99; fi
  case "$role" in
    2)
      ensure_feature_dependencies "speed-test" "iperf3:iperf3" || return 1
      speed_test_outside_server
      return $?
      ;;
    1) ;;
    *) err_msg "Invalid role."; return 1 ;;
  esac
  build_tunnel_inventory || return 1
  print_tunnel_inventory || return 1
  echo "Choose rows, e.g. 1,3 or 1 3."
  ui_option 0 "Test all listed tunnels"
  echo "Tests follow the table order. Duplicate rows are ignored."
  ui_read "Tunnel rows (00=menu): " selected || return 99
  if is_main_menu_token "$selected"; then return_main_msg; return 99; fi
  parse_tunnel_rows "$selected" "${#INV_TYPE[@]}" || return 1
  ui_read "Duration per tunnel in seconds [10] (00=menu): " duration || return 99
  if is_main_menu_token "$duration"; then return_main_msg; return 99; fi
  duration="${duration:-10}"
  [[ "$duration" =~ ^[0-9]{1,4}$ ]] && [ "$((10#$duration))" -ge 1 ] && [ "$((10#$duration))" -le 3600 ] || {
    err_msg "Duration must be from 1 to 3600 seconds."; return 1;
  }
  duration="$((10#$duration))"
  ensure_feature_dependencies "speed-test" "iperf3:iperf3" "timeout:coreutils" || return 1
  if iperf3 --help 2>&1 | grep -q -- '--connect-timeout'; then connect_options=(--connect-timeout 5000); fi
  echo "Keep the outside speed-test server running. These client tests stop automatically."
  local direction leg
  local -a legs=() opts=()
  ui_read "1 Iran -> Kharej | 2 Reverse | 3 Both [1, 00=back]: " direction || return 99
  case ${direction:-1} in
    1) legs=(upload) ;;
    2) legs=(download) ;;
    3) legs=(upload download) ;;
    00) return 99 ;;
    *) err_msg "Invalid direction"; return 1 ;;
  esac
  echo "TCP | 4 streams | $duration seconds per direction"
  saved_int="$(trap -p INT)"
  trap 'interrupted=1' INT
  for row in "${SELECTED_ROWS[@]}"; do
    [ "$interrupted" -eq 0 ] || break
    idx=$((row - 1)); ifc="${INV_IFACE[$idx]:-}"
    local_ip="${INV_LOCAL[$idx]:-}"; local_ip="${local_ip%%/*}"
    target="${INV_TARGET[$idx]:-}"; target="${target%%/*}"
    echo
    echo "============================================================"
    echo "[$((completed + 1))/${#SELECTED_ROWS[@]}] row $row | ${INV_TYPE[$idx]} ID ${INV_ID[$idx]} | $ifc"
    echo "Local: ${local_ip:-missing} -> Remote: ${target:-missing}"
    if [ "${INV_STATE[$idx]:-}" = pending-key ] || ! validate_ipv4 "$local_ip" || ! validate_ipv4 "$target" || ! tunnel_iface_is_up "$ifc"; then
      warn_msg "Skipped: interface is down/pending or a tunnel IP is missing."
      results+=("SKIPPED"); skipped=$((skipped + 1)); completed=$((completed + 1))
      continue
    fi
    command=(iperf3 -4 -c "$target" -B "$local_ip" -p 5201 -t "$duration" -P 4 "${connect_options[@]}")

    rc=0
    for leg in "${legs[@]}"; do
      opts=()
      if [[ $leg == download ]]; then opts=(-R); echo "Kharej -> Iran"; else echo "Iran -> Kharej"; fi
      if loaded_test "$ifc" "$target" "$duration" "${command[@]}" "${opts[@]}"; then :
      else rc=$?; break; fi
      if ((interrupted)); then break; fi
    done
    completed=$((completed + 1))
    if [ "$interrupted" -eq 1 ] || [ "$rc" -eq 130 ]; then
      results+=("INTERRUPTED")
      warn_msg "Testing cancelled; remaining rows will not run."
      break
    elif [ "$rc" -eq 0 ]; then
      results+=("OK"); ok=$((ok + 1))
    else
      results+=("FAILED($rc)"); failed=$((failed + 1))
      warn_msg "This test failed (status $rc); continuing with the next selected row."
    fi
  done
  speed_test_restore_int_trap "$saved_int"
  echo
  ui_group "Speed test summary"
  print_tunnel_inventory speed "${SELECTED_ROWS[@]}"
  echo "Selected=${#SELECTED_ROWS[@]} completed=$completed ok=$ok failed=$failed skipped=$skipped"
  echo "Iran client tests finished. The outside server remains running until you close it."
  return 0
}
# Legacy aggregate cleanup helpers. v11 cannot create or apply ECMP profiles.
aggregate_config_file() { echo "$AGG_CONFIG_DIR/profile-$1.conf"; }
aggregate_iface_name() { echo "${AGG_IFACE_PREFIX}$1"; }
aggregate_service_name() { echo "gretun-aggregate@$1.service"; }
aggregate_collect_ids() {
  local f id
  [ -d "$AGG_CONFIG_DIR" ] || return 0
  for f in "$AGG_CONFIG_DIR"/profile-*.conf; do
    [ -e "$f" ] || continue
    id="${f##*/profile-}"; id="${id%.conf}"
    validate_tunnel_id "$id" && echo "$id"
  done | sort -n -u
}
aggregate_remove_profile() {
  local id="$1"
  systemctl disable --now "$(aggregate_service_name "$id")" >/dev/null 2>&1 || true
  ip link delete "$(aggregate_iface_name "$id")" >/dev/null 2>&1 || true
  rm -f "$(aggregate_config_file "$id")"
  echo "[OK] Legacy aggregate profile $id removed."
}
iperf3_prepare_firewall() {
  local owner="$1" i
  build_tunnel_inventory || return 1
  for i in "${!INV_TYPE[@]}"; do
    [[ ${INV_STATE[i]} == active ]] || continue
    fw_rule "$owner" INPUT -i "${INV_IFACE[i]}" -s "${INV_TARGET[i]%%/*}" -p tcp --dport 5201 || return 1
  done
  return 0
}
# Tests do not restart services or alter routes.
ping_inventory_item() {
  local i=$(($1-1)) dst src dev bind route
  dst=${INV_TARGET[i]%%/*}; src=${INV_LOCAL[i]%%/*}; dev=${INV_IFACE[i]}
  if [[ ${INV_STATE[i]} == pending-key ]] || ! validate_ipv4 "$dst" || ! tunnel_iface_is_up "$dev"; then
    warn_msg "Skipped (check link and peer)"
    return 2
  fi
  bind="$dev"
  if [[ ${INV_TYPE[i]} =~ ^(tinc|wstun|sshtun)$ ]]; then
    route=$(ip -4 route get "$dst" from "$src" 2>/dev/null) || route=""
    if [[ " $route " != *" dev $dev "* ]]; then err_msg "Wrong route (see 7 > 7)"; return 1; fi
    bind="$src"
  fi
  LC_ALL=C ping -4 -n -I "$bind" -c 4 -W 2 "$dst" |
    sed -u -E '1s/^(PING [^ ]+ \([^)]+\)) from [^:]+: /\1: /' || return 1
}
test_tunnels_menu() {
  local selected row ok=0 failed=0 skipped=0
  local -a SELECTED_ROWS=()
  show_header "Ping"
  build_tunnel_inventory && print_tunnel_inventory ping || return 1
  printf '%b4 packets    [0] All    [00] Back%b\n' "$C_CYAN" "$C_RESET"
  ui_read "Rows (example 1,3): " selected || return 99
  [[ $selected != 00 ]] || return 99
  parse_tunnel_rows "$selected" "${#INV_ID[@]}" || return 1
  echo
  for row in "${SELECTED_ROWS[@]}"; do
    if ping_inventory_item "$row"; then ok=$((ok+1))
    else
      case $? in 2) skipped=$((skipped+1)) ;; *) failed=$((failed+1)) ;; esac
    fi
  done
  if (( ${#SELECTED_ROWS[@]} > 1 )); then
    printf '\nOK %d   Failed %d   Skipped %d\n' "$ok" "$failed" "$skipped"
  fi
  return 0
}

reset_all_tunnels() {
  show_header "Reset all tunnels"
  build_tunnel_inventory && print_tunnel_inventory || return 1
  echo "This will restart/recreate all saved normal GRE, GRE Plus, VXLAN Plus, WireGuard, tinc, WSS and SSH tunnels from their saved configs."
  echo "It will also re-enable their systemd services for boot."
  echo
  if ! confirm_yes "Continue with reset all tunnels?"; then
    echo "Cancelled."
    return
  fi
  diagnostic_event "MANUAL" "manager" "manual reset-all started by operator"
  echo
  echo "Stopping WireGuard first..."
  local ids id failed=0
  for id in $(gre_collect_ids); do (gre_load_config "$id") || { err_msg "Cannot reset unmanaged GRE $id"; return 1; }; done
  for id in $(greplus_collect_ids); do (greplus_load_config "$id") || { err_msg "Cannot reset unmanaged GRE Plus $id"; return 1; }; done
  for id in $(wg_collect_ids); do (wg_load_meta "$id") || { err_msg "Cannot reset unmanaged WireGuard $id"; return 1; }; done
  ids="$(wg_collect_ids || true)"
  while IFS= read -r id; do
    [ -n "$id" ] || continue
    systemctl stop "$(wg_service_name "$id")" 2>/dev/null || true
    wg-quick down "$(wg_iface_name "$id")" >/dev/null 2>&1 || true
    ip link delete "$(wg_iface_name "$id")" 2>/dev/null || true
  done <<< "$ids"
  echo "Stopping GRE Plus and normal GRE tunnels..."
  ids="$(greplus_collect_ids || true)"
  while IFS= read -r id; do
    [ -n "$id" ] || continue
    systemctl stop "$(greplus_service_name "$id")" 2>/dev/null || true
    ip link set dev "$(greplus_iface "$id")" down 2>/dev/null || true
    ip tunnel del "$(greplus_iface "$id")" 2>/dev/null || true
  done <<< "$ids"
  ids="$(gre_collect_ids || true)"
  while IFS= read -r id; do
    [ -n "$id" ] || continue
    systemctl stop "$(gre_service_name "$id")" 2>/dev/null || true
    ip link set dev "$(gre_iface "$id")" down 2>/dev/null || true
    ip tunnel del "$(gre_iface "$id")" 2>/dev/null || true
    ip link delete "$(gre_iface "$id")" 2>/dev/null || true
  done <<< "$ids"
  echo
  echo "Starting transports before dependent links..."
  ids="$(gre_collect_ids || true)"
  while IFS= read -r id; do
    [ -n "$id" ] || continue
    if gre_load_config "$id"; then
      if gre_create_tunnel 0 && gre_install_service "$id"; then
        echo "[OK] GRE tunnel $id reset"
      else
        failed=$((failed + 1)); echo "[WARN] GRE tunnel $id reset failed"
      fi
    fi
  done <<< "$ids"
  echo

  ids="$(greplus_collect_ids || true)"
  while IFS= read -r id; do
    [ -n "$id" ] || continue
    if greplus_load_config "$id"; then
      if greplus_create_tunnel 0 && greplus_install_service "$id"; then
        echo "[OK] GRE Plus tunnel $id reset"
      else
        failed=$((failed + 1)); echo "[WARN] GRE Plus tunnel $id reset failed"
      fi
    fi
  done <<< "$ids"
  echo

  ids="$(wg_collect_ids || true)"
  while IFS= read -r id; do
    [ -n "$id" ] || continue
    if wg_load_meta "$id" && [ -z "${REMOTE_WG_PUBLIC_KEY:-}" ]; then
      echo "[SKIP] WireGuard tunnel $id is pending peer key"
      continue
    fi
    if wg_restart_one_tunnel "$id"; then
      echo "[OK] WireGuard tunnel $id reset"
    else
      failed=$((failed + 1)); echo "[WARN] WireGuard tunnel $id reset failed"
    fi
  done <<< "$ids"
  echo
  for id in $(gt_list); do
    systemctl restart "gretun-link@$id.service" || failed=$((failed+1))
  done
  for id in $(vx_ids); do
    systemctl restart "gretun-vxplus@$id.service" || failed=$((failed+1))
  done
  build_tunnel_inventory && print_tunnel_inventory || return 1
  if [ "$failed" -gt 0 ]; then err_msg "Reset completed with $failed tunnel failure(s)."; return 1; fi
  ok_msg "Reset complete."
  diagnostic_event "MANUAL" "manager" "manual reset-all finished"
}
# -----------------------------
# Persistent disconnect / restart diagnostics
# -----------------------------
diagnostics_collect_current() {
  local i kind id ifc svc target
  build_tunnel_inventory 0 || return 1
  if [ "${#INV_TYPE[@]}" -eq 0 ]; then
    warn_msg "No managed tunnel was found."
    return 1
  fi
  info_msg "Saving a current diagnostic snapshot for every tunnel..."
  for i in "${!INV_TYPE[@]}"; do
    kind="${INV_TYPE[$i]}"; id="${INV_ID[$i]}"; ifc="${INV_IFACE[$i]}"; target="${INV_TARGET[$i]:-}"
    case "$kind" in
      gre) svc="$(gre_service_name "$id")" ;;
      greplus) svc="$(greplus_service_name "$id")" ;;
      wireguard) svc="$(wg_service_name "$id")" ;;
      tinc|wstun|sshtun) svc="gretun-link@$ifc.service" ;;
      vxplus) svc="gretun-vxplus@$id.service" ;;
      *) svc="" ;;
    esac
    diagnostic_capture "$kind" "$id" "$ifc" "$svc" "$target" "manual diagnostic snapshot"
  done
  diagnostic_event "MANUAL" "manager" "current snapshot saved for ${#INV_TYPE[@]} tunnel(s)"
  ok_msg "Snapshot saved to $DIAG_DETAIL_LOG"
}
diagnostics_show_events() {
  diagnostic_prepare_logs || { err_msg "Cannot create/read $DIAG_LOG_DIR"; return 1; }
  show_header "Recent Tunnel Errors / Restarts"
  if [ ! -s "$DIAG_EVENT_LOG" ]; then
    warn_msg "No health error or restart has been recorded yet."
    return 0
  fi
  echo "Log file: $DIAG_EVENT_LOG"
  echo "Showing the latest 200 events:"
  echo
  tail -n 200 "$DIAG_EVENT_LOG"
}
diagnostics_show_details() {
  diagnostic_prepare_logs || { err_msg "Cannot create/read $DIAG_LOG_DIR"; return 1; }
  show_header "Detailed Failure Evidence"
  if [ ! -s "$DIAG_DETAIL_LOG" ]; then
    warn_msg "No detailed failure snapshot has been recorded yet."
    return 0
  fi
  echo "Log file: $DIAG_DETAIL_LOG"
  echo "Showing the latest 350 lines:"
  echo
  tail -n 350 "$DIAG_DETAIL_LOG"
}
diagnostics_show_services() {
  diagnostic_prepare_logs || { err_msg "Cannot create/read $DIAG_LOG_DIR"; return 1; }
  show_header "Raw Tunnel Service Messages"
  if [ ! -s "$DIAG_SERVICE_LOG" ]; then
    warn_msg "No tunnel service message has been recorded yet."
    echo "Services will write here after their next start/restart."
    return 0
  fi
  echo "Log file: $DIAG_SERVICE_LOG"
  echo "Showing the latest 300 service messages:"
  echo
  tail -n 300 "$DIAG_SERVICE_LOG"
}
diagnostics_export_report() {
  local report="/root/gretun-diagnostic-$(diag_filename_stamp).log"
  diagnostics_collect_current || true
  {
    echo "GRE-TUN diagnostic report"
    echo "Generated: $(diag_now)"
    echo "Version: $APP_VERSION"
    echo
    echo "===== health timer ====="
    systemctl status gretun-health.timer gretun-health.service --no-pager 2>&1 || true
    echo
    echo "===== recorded events ====="
    cat "$DIAG_EVENT_LOG" 2>/dev/null || true
    echo
    echo "===== raw tunnel service output ====="
    cat "$DIAG_SERVICE_LOG" 2>/dev/null || true
    echo
    echo "===== detailed snapshots ====="
    cat "$DIAG_DETAIL_LOG" 2>/dev/null || true
  } > "$report" 2>&1
  chmod 600 "$report" 2>/dev/null || true
  ok_msg "Complete report created: $report"
  echo "Send this file for analysis after the next interruption."
}
diagnostics_clear_logs() {
  if ! confirm_yes "Delete the saved diagnostic logs?"; then
    echo "Cancelled."
    return 0
  fi
  diagnostic_prepare_logs || return 1
  : > "$DIAG_EVENT_LOG"
  : > "$DIAG_DETAIL_LOG"
  : > "$DIAG_SERVICE_LOG"
  rm -f "${DIAG_EVENT_LOG}.1" "${DIAG_DETAIL_LOG}.1" "${DIAG_SERVICE_LOG}.1" 2>/dev/null || true
  ok_msg "Saved diagnostic logs cleared."
}
diagnostics_menu() {
  diagnostic_prepare_logs || { err_msg "Cannot initialize diagnostic log storage."; return 1; }
  while true; do
    show_header "Diagnostics and logs"
    ui_option 1 "Recent errors and restarts"
    ui_option 2 "Service output"
    ui_option 3 "Failure details"
    ui_option 4 "Capture current state"
    ui_option 5 "Export report to /root"
    ui_option 6 "Clear logs" "$C_RED"
    ui_option 7 "tinc / WSS / SSH status and logs"
    ui_option 00 "Back" "$C_DIM"
    echo
    ui_read "Choose diagnostics option [1-7/00]: " DIAG_CHOICE || return 99
    case "$DIAG_CHOICE" in
      1) diagnostics_show_events; pause ;;
      2) diagnostics_show_services; pause ;;
      3) diagnostics_show_details; pause ;;
      4) diagnostics_collect_current; pause ;;
      5) diagnostics_export_report; pause ;;
      6) diagnostics_clear_logs; pause ;;
      7) ui_action gt_diag ;;
      00) return_main_msg; return 0 ;;
      *) err_msg "Invalid option"; sleep 1 ;;
    esac
  done
}
# -----------------------------
# HAProxy port forward manager
# -----------------------------
# v8.8.x HAProxy additions:
# - add/update multiple ports in one step (comma or whitespace separated)
# - choose a target from the unified tunnel inventory or enter a custom IPv4
# - explicit HTTP vs TCP selection
# - TCP forwards automatically receive matching UDP DNAT/SNAT/FORWARD rules
# - UDP rules live in dedicated iptables chains and are rebuilt from HAProxy state
# - changing TCP <-> HTTP, deleting a port, or changing its target automatically
#   adds/removes/updates the managed UDP forwarding rules
haproxy_configured_maxconn() {
  # Only the global setting applies here; frontend/defaults maxconn must not be rewritten.
  [ -f "$HAPROXY_CONFIG" ] || return 0
  awk '
    /^[[:space:]]*global([[:space:]]|$)/ { in_global=1; next }
    in_global && /^[^[:space:]#]/ { exit }
    in_global && /^[[:space:]]*maxconn[[:space:]]+[0-9]+([[:space:]#]|$)/ {
      print $2; exit
    }
  ' "$HAPROXY_CONFIG"
}
haproxy_base_header() {
  # Silent WebSocket-safe profile:
  # - no access logging by default, so HAProxy does not spam journald/syslog for every WS request
  # - keep HTTP mode for WebSocket forwarding
  # - longer tunnel timeout + TCP keepalive to avoid random long-lived WS drops
  local maxconn_line="" existing_maxconn=""
  if [ -f "$HAPROXY_CONFIG" ]; then
    existing_maxconn="$(haproxy_configured_maxconn)"
  else
    existing_maxconn="$HAPROXY_MAXCONN"
  fi
  [ -z "$existing_maxconn" ] || maxconn_line="    maxconn $existing_maxconn"
  cat <<EOF_HEADER
global
${maxconn_line}
    daemon
    stats socket /run/haproxy/admin.sock mode 660 level admin
defaults
    mode http
    option dontlognull
    option clitcpka
    option srvtcpka
    timeout connect 10s
    timeout http-request 15s
    timeout queue 30s
    timeout client 2h
    timeout server 2h
    timeout client-fin 30s
    timeout server-fin 30s
    timeout tunnel 12h
EOF_HEADER
}
haproxy_is_installed() {
  command -v haproxy >/dev/null 2>&1
}
haproxy_install_package() {
  if haproxy_is_installed; then
    ok_msg "HAProxy is already installed."
    return 0
  fi
  info_msg "HAProxy is not installed. Installing now..."
  if command -v apt-get >/dev/null 2>&1; then
    apt-get update || true
    DEBIAN_FRONTEND=noninteractive apt-get install -y haproxy
  elif command -v dnf >/dev/null 2>&1; then
    dnf install -y haproxy
  elif command -v yum >/dev/null 2>&1; then
    yum install -y haproxy
  else
    err_msg "No supported package manager found. Install haproxy manually first."
    return 1
  fi
  if ! haproxy_is_installed; then
    err_msg "HAProxy installation failed."
    return 1
  fi
  systemctl enable haproxy >/dev/null 2>&1 || true
  ok_msg "HAProxy installed."
}
haproxy_cleanup_legacy_limits() {
  # Remove only the exact systemd override created by older GRETUN versions.
  # A custom administrator override is left alone.
  local override="/etc/systemd/system/haproxy.service.d/99-gretun-limits.conf"
  if [ -f "$override" ] && printf '[Service]\nLimitNOFILE=2097152\nTasksMax=infinity\n' | cmp -s - "$override"; then
    rm -f "$override"
    systemctl daemon-reload
  fi
}
haproxy_normalize_proto() {
  local proto="${1:-http}"
  proto="$(printf '%s' "$proto" | tr '[:upper:]' '[:lower:]')"
  case "$proto" in
    tcp) echo "tcp" ;;
    *) echo "http" ;;
  esac
}
haproxy_toggle_proto() {
  local proto
  proto="$(haproxy_normalize_proto "${1:-http}")"
  if [ "$proto" = "tcp" ]; then
    echo "http"
  else
    echo "tcp"
  fi
}
hap_digest() {
  if [[ -f $HAPROXY_CONFIG ]]; then sha256sum "$HAPROXY_CONFIG"; else echo absent; fi
}

# Modify only recognized manager blocks; refuse ambiguous/customized edits.
hap_model() {
  python3 - "$HAPROXY_CONFIG" "$@" <<'PYMODEL'
from pathlib import Path
import sys,re,ipaddress
file,action,*args=sys.argv[1:]
def stop(m): sys.exit("HAProxy: "+m)
def read(p): return Path(p).read_bytes().decode('utf8','surrogateescape')
def emit(s): sys.stdout.buffer.write(s.encode('utf8','surrogateescape'))
def number(n):
 if not re.fullmatch('[1-9][0-9]{0,4}',n) or int(n)>65535: stop('invalid port '+n)
 return n
def render(n,ip,t,mode):
 if mode not in ('http','tcp'): stop('bad mode')
 ipaddress.IPv4Address(ip)
 number(n);number(t)
 extra='    option forwardfor\n' if mode=='http' else ''
 server='    option http-keep-alive\n    http-reuse safe\n' if mode=='http' else ''
 return (f'frontend ws_{n}_in\n    bind *:{n}\n    mode {mode}\n    no log\n{extra}    default_backend ws_{n}_out\n\n'
 f'backend ws_{n}_out\n    mode {mode}\n    no log\n{server}    server foreign_{n} {ip}:{t}\n')
s=read(file) if Path(file).exists() else ''
parts=re.split(r'(?m)(?=^[ \t]*(?:global|defaults|listen|frontend|backend|peers|resolvers|userlist|mailers|cache|program|ring|log-forward|http-errors|fcgi-app|traces|crt-store|quic-initial|acme|log-profile)\b)',s)
blocks={}; rows={}
for i,part in enumerate(parts):
 m=re.match(r'\s*(frontend|backend)\s+ws_([0-9]+)_(in|out)(?=\s|$)',part)
 if not m: continue
 kind,n,side=m.groups()
 if (kind,side) not in [('frontend','in'),('backend','out')]: continue
 number(n)
 if (n,side) in blocks: stop('duplicate section '+n)
 blocks[n,side]=i
 if side=='in': continue
 servers=re.findall(r'(?m)^\s*server\s+\S+\s+(\S+)',part)
 if len(servers)!=1 or not re.fullmatch(r'[0-9.]+:[0-9]+',servers[0]): stop('custom backend ws_'+n+'_out; refusing ambiguous edit')
 ip,t=servers[0].split(':')
 mode=re.search(r'(?m)^\s*mode\s+(\w+)',part)
 rows[n]=(ip,t,mode[1] if mode else 'http')
 render(n,*rows[n])
if action=='list':
 for n in sorted(rows,key=int): print(n,*rows[n])
 sys.exit()
target={}
for line in read(args[0]).splitlines():
 n,ip,t,mode=line.split()
 if n in target: stop('duplicate port '+n)
 render(n,ip,t,mode)
 target[n]=(ip,t,mode)
if not s.strip(): parts=[read(args[1])]
def compact(v): return [' '.join(x.split()) for x in v.splitlines() if x.strip() and not x.lstrip().startswith('#')]
for n,old in rows.items():
 if target.get(n)==old: continue
 if (n,'in') not in blocks: stop('missing frontend '+n)
 f,b=blocks[n,'in'],blocks[n,'out']
 if compact(parts[f]+parts[b])!=compact(render(n,*old)): stop('custom directives on port '+n+'; left untouched')
 for i in [f,b]: parts[i]=''.join(x for x in parts[i].splitlines(True) if x.lstrip().startswith('#'))
s=''.join(parts)
for n in sorted(target,key=int):
 if rows.get(n)==target[n]: continue
 if (n,'in') in blocks and n not in rows: stop('frontend already exists '+n)
 if re.search(r'(?m)^\s*bind\s+[^\n#]*:'+n+r'(?=\s|,|$)',s): stop('bind conflict '+n)
 s+='\n'+render(n,*target[n])
emit(s)
PYMODEL
}
haproxy_export_entries() { hap_model list; }

haproxy_write_entries_file() (
  local entries_file="$1" dir stage backup="" current running=0
  [[ -f $entries_file ]] || return 1
  exec 8>"${HAP_LOCK:-/run/gretun-haproxy.lock}" || return 1
  flock -w 8 8 || { err_msg "HAProxy busy"; return 1; }
  current="$(hap_digest)" || return 1
  [[ $current == "${HAP_BASE:-}" && ! -L "$HAPROXY_CONFIG" ]] || { err_msg "Config changed or is a symlink. Reopen this action."; return 1; }
  dir="$(dirname "$HAPROXY_CONFIG")"
  mkdir -p "$dir" "$HAPROXY_BACKUP_DIR" || return 1
  stage="$(mktemp -d "$dir/.gretun.XXXXXXXX")" || return 1
  trap 'rm -rf "$stage"' EXIT
  haproxy_base_header > "$stage/base" || return 1
  hap_model write "$entries_file" "$stage/base" > "$stage/cfg" || return 1
  haproxy -c -f "$stage/cfg" || return 1
  if [[ -f $HAPROXY_CONFIG ]]; then
    backup="$(mktemp "$HAPROXY_BACKUP_DIR/haproxy.cfg.XXXXXXXX.bak")" || return 1
    cp -p "$HAPROXY_CONFIG" "$backup" || return 1
    chmod --reference="$backup" "$stage/cfg" && chown --reference="$backup" "$stage/cfg" || return 1
    echo "Backup: $backup"
  else chmod 600 "$stage/cfg" || return 1; fi
  systemctl is-active --quiet haproxy && running=1
  [[ $(hap_digest) == "$current" ]] || { err_msg "Concurrent change"; return 1; }
  mv -f "$stage/cfg" "$HAPROXY_CONFIG" || return 1
  local op=start
  ((running)) && op=reload
  if systemctl "$op" haproxy && systemctl is-active --quiet haproxy && udp_reconcile apply; then
    fw_auto || { err_msg "HAProxy changed; review UFW sync in menu 10."; return 1; }
    if ! haproxy_install_udp_service; then warn_msg "Changes live, persistence failed"; return 1; fi
    return 0
  fi
  err_msg "Apply failed. Restoring HAProxy."
  if [[ -n $backup ]]; then
    cp -p "$backup" "$stage/old" && mv -f "$stage/old" "$HAPROXY_CONFIG" || { err_msg "Restore manually: $backup"; return 1; }
  else rm -f "$HAPROXY_CONFIG"; fi
  if ((running)); then systemctl reload haproxy || err_msg "Reload failed; check $backup"
  else systemctl stop haproxy || true; fi
  udp_reconcile apply || warn_msg "Check UDP state after rollback."
  return 1
)

# Convert "2086 443 2052" or "2086,443,2052" (or a mixture) into HAP_PORTS[].
# Duplicate ports are removed while preserving the first occurrence.
haproxy_parse_port_list() {
  local raw="${1:-}" token
  local -A seen=()
  HAP_PORTS=()
  local -a tokens=()
  read -ra tokens <<< "${raw//,/ }"
  for token in "${tokens[@]}"; do
    [[ $token =~ ^[0-9]{1,5}$ ]] || { err_msg "Invalid port: $token"; return 1; }
    token=$((10#$token))
    validate_port "$token" || { err_msg "Invalid port: $token"; return 1; }
    if [ -z "${seen[$token]+x}" ]; then
      HAP_PORTS+=("$token")
      seen[$token]=1
    fi
  done
  [ "${#HAP_PORTS[@]}" -gt 0 ] || { err_msg "No valid port was entered."; return 1; }
}
haproxy_prompt_protocol() {
  local input
  echo -e "${C_BOLD}${C_WHITE}Forward protocol:${C_RESET}"
  echo -e "  ${C_YELLOW}1)${C_RESET} TCP  ${C_DIM}(HAProxy TCP + automatic UDP forward; recommended for Shadowsocks/raw TCP)${C_RESET}"
  echo -e "  ${C_CYAN}2)${C_RESET} HTTP ${C_DIM}(HAProxy HTTP/WebSocket only; managed UDP rules are removed)${C_RESET}"
  echo
  ui_read "Choose protocol [1=tcp, 2=http] (00=menu): " input
  if is_main_menu_token "$input"; then return_main_msg; return 99; fi
  case "$(printf '%s' "$input" | tr '[:upper:]' '[:lower:]')" in
    1|tcp|t) HAP_SELECTED_PROTO="tcp" ;;
    2|http|h) HAP_SELECTED_PROTO="http" ;;
    *) err_msg "Invalid protocol selection."; return 1 ;;
  esac
}
haproxy_target_inventory() { print_tunnel_inventory full; }
# Sets HAP_TARGET_IP. The operator may choose a numbered tunnel row or type any IPv4.
haproxy_prompt_target_ip() {
  local prompt_label="${1:-Select target tunnel number or enter target IPv4}"
  local input idx count target
  build_tunnel_inventory 0 || return 1
  count="${#INV_TYPE[@]}"
  if [ "$count" -gt 0 ]; then
    haproxy_target_inventory || true
    echo "Choose a tunnel row or type a custom IPv4."
  else
    warn_msg "No managed tunnel was found. You can still enter a target IPv4 manually."
  fi
  ui_read "$prompt_label (00=menu): " input
  if is_main_menu_token "$input"; then return_main_msg; return 99; fi
  if validate_ipv4 "$input"; then
    HAP_TARGET_IP="$input"
    return 0
  fi
  if [[ "$input" =~ ^[0-9]+$ ]] && [ "$input" -ge 1 ] && [ "$input" -le "$count" ]; then
    idx=$((10#$input - 1))
    [[ ${INV_STATE[idx]} == active ]] || { err_msg "Select an active interface"; return 1; }
    target="${INV_TARGET[$idx]:-}"
    target="${target%%/*}"
    if ! validate_ipv4 "$target"; then
      err_msg "Selected tunnel does not have a valid remote tunnel IPv4."
      return 1
    fi
    HAP_TARGET_IP="$target"
    info_msg "Selected ${INV_TYPE[$idx]} ${INV_IFACE[$idx]} -> $HAP_TARGET_IP"
    return 0
  fi
  err_msg "Invalid selection/IP: $input"
  return 1
}
# -----------------------------
# Managed UDP companion forwarding for TCP HAProxy rows
# -----------------------------
# HAProxy itself forwards TCP/HTTP only. For TCP rows (e.g. Shadowsocks), UDP
# on the same public port is forwarded at L3 with the exact direct DNAT/SNAT/
# FORWARD rules that are known to work with GRE. v8.8.0 used intermediate
# custom chains; some hosts/firewall stacks did not reliably traverse those
# jumps. v8.8.1 writes only our own commented rules directly into the built-in
# chains and removes only rules carrying the gretun-hap-udp-* marker.
HAP_UDP_PRE_CHAIN="GRETUN_HAP_UDP_PRE"       # legacy v8.8.0 migration only
HAP_UDP_POST_CHAIN="GRETUN_HAP_UDP_POST"     # legacy v8.8.0 migration only
HAP_UDP_FWD_CHAIN="GRETUN_HAP_UDP_FWD"       # legacy v8.8.0 migration only
# Read a single snapshot. Delete only exact, tagged rules and keep unrelated ones.
udp_reconcile() (
  local mode="$1" dir port target tport proto i ifc local_ip route
  dir="$(mktemp -d)" || return 1
  trap 'rm -rf "$dir"' EXIT
  haproxy_export_entries > "$dir/rows" || return 1
  : > "$dir/plan"
  declare -A paths=() sources=() states=()
  if grep -q ' tcp$' "$dir/rows"; then
    build_tunnel_inventory 0 || return 1
    for i in "${!INV_TYPE[@]}"; do
      target="${INV_TARGET[i]%%/*}"
      validate_ipv4 "$target" || continue
      paths[$target]="${INV_IFACE[i]}"; sources[$target]="${INV_LOCAL[i]%%/*}"; states[$target]="${INV_STATE[i]}"
    done
  fi
  while read -r port target tport proto; do
    [[ -n $port ]] || continue
    printf 'tcp %s\n' "$port" >> "$dir/plan"
    [[ $proto == tcp ]] || continue
    if [[ -z ${paths[$target]:-} ]]; then
      route="$(ip -4 route get "$target")" || return 1
      paths[$target]="$(awk '{for(i=1;i<=NF;i++) if($i=="dev"){print $(i+1);exit}}' <<< "$route")"
      sources[$target]="$(awk '{for(i=1;i<=NF;i++) if($i=="src"){print $(i+1);exit}}' <<< "$route")"
      states[$target]=active
    fi
    ifc="${paths[$target]}"; local_ip="${sources[$target]}"
    if [[ ${states[$target]} != active || -z $ifc ]] || ! validate_ipv4 "$local_ip"; then
      err_msg "Inactive/unresolved path for $target. No rule changes."; return 1
    fi
    printf 'udp %s %s %s %s %s\n' "$port" "$target" "$tport" "$ifc" "$local_ip" >> "$dir/plan"
  done < "$dir/rows"
  if [[ $mode == apply ]] && grep -q '^udp ' "$dir/plan"; then enable_ip_forward || return 1; fi
  python3 - "$dir/plan" "$mode" <<'PYRULE'
import subprocess as sp,sys,shlex,re,collections
plan,mode=sys.argv[1:]
def run(*a,stdin=None):
 return sp.run(a,input=stdin,text=True,stdout=sp.PIPE,check=True,timeout=20).stdout
def read_rules():
 rules=[]
 for table in ('nat','filter'):
  for line in run('iptables','-w','5','-t',table,'-S').splitlines():
   if 'gretun-hap-' not in line: continue
   row=shlex.split(line)
   if row[0]!='-A' or '--comment' not in row: continue
   tag=row[row.index('--comment')+1]
   if re.fullmatch(r'gretun-hap-(?:udp-(?:pre|post|out|back)|tcp-in)-[0-9]+',tag): rules.append((table,tuple(row[1:])))
 return rules
wanted=[]
def add(table,chain,body,tag,action):
 wanted.append((table,tuple((chain+' '+body+' -m comment --comment gretun-hap-'+tag+' -j '+action).split())))
for line in open(plan):
 typ,p,*rest=line.split()
 if typ=='tcp':
  add('filter','INPUT',f'-p tcp -m tcp --dport {p}','tcp-in-'+p,'ACCEPT')
  continue
 dst,t,dev,src=rest
 if not re.fullmatch(r'[a-zA-Z0-9_.:@-]+',dev): sys.exit('invalid device')
 add('nat','PREROUTING',f'-p udp -m udp --dport {p}','udp-pre-'+p,f'DNAT --to-destination {dst}:{t}')
 body=f'-d {dst}/32 -o {dev} -p udp -m udp --dport {t}'
 add('nat','POSTROUTING',body,'udp-post-'+p,'SNAT --to-source '+src)
 add('filter','FORWARD',body,'udp-out-'+p,'ACCEPT')
 add('filter','FORWARD',f'-s {dst}/32 -i {dev} -p udp -m udp --sport {t} -m conntrack --ctstate RELATED,ESTABLISHED','udp-back-'+p,'ACCEPT')
def key(r):
 table,row=r
 return (table,tuple('RELATED,ESTABLISHED' if x=='ESTABLISHED,RELATED' else x for x in row))
def delta(old,new):
 left=collections.Counter(map(key,new)); extra=[]
 for r in old:
  if left[key(r)]: left[key(r)]-=1
  else: extra.append(r)
 return extra
def apply(old,new):
 changes=[]
 for table in ('filter','nat'):
  lines=[]
  for op,items in [('-D',delta(old,new)),('-I',delta(new,old))]:
   for tab,row in items:
    if tab!=table: continue
    if any(not re.fullmatch('[a-zA-Z0-9_.,:/@+!-]+',x) for x in row): sys.exit('unexpected rule syntax')
    lines.append(('-A' if op=='-I' and row[0]=='INPUT' else op)+' '+' '.join(row))
  if lines: changes.extend(['*'+table,*lines,'COMMIT'])
 if changes:
  batch='\n'.join(changes)+'\n'
  for flags in ([['--test']] if mode=='preview' else [['--test'],[]]): run('iptables-restore','-w','5','--noflush',*flags,stdin=batch)
old=read_rules()
def equal(a,b): return collections.Counter(map(key,a))==collections.Counter(map(key,b))
if equal(old,wanted): sys.exit()
if mode=='preview':
 print('Managed rule preview: +%s / -%s' % (len(delta(wanted,old)),len(delta(old,wanted))))
 apply(old,wanted)
 sys.exit()
if mode=='check': sys.exit(1)
try:
 apply(old,wanted)
 if not equal(read_rules(),wanted): raise RuntimeError('rule verification failed')
except Exception:
 apply(read_rules(),old)
 raise
PYRULE
)
haproxy_sync_udp_rules() (
  exec 8>"${HAP_LOCK:-/run/gretun-haproxy.lock}" || return 1
  flock -w 8 8 || return 1
  udp_reconcile apply
)
haproxy_repair_udp() {
  haproxy_sync_udp_rules || { err_msg "Rule sync failed"; return 1; }
  fw_auto || return 1
  ok_msg "Managed rules verified. End-to-end traffic not tested."
}
haproxy_udp_self_heal_check() {
  [[ -f $HAPROXY_CONFIG ]] || return 0
  haproxy_sync_udp_rules
}
haproxy_periodic_udp_repair() { haproxy_udp_self_heal_check; }

haproxy_install_udp_service() {
  command -v systemctl >/dev/null 2>&1 || return 0
  install_manager_binary >/dev/null 2>&1 || return 1
  [ -s "$INSTALL_BIN" ] || return 1
  # Boot-time sync service kept exactly as before.
  cat > "$HAPROXY_UDP_SERVICE_UNIT" <<EOF_UDP_SERVICE || return 1
[Unit]
Description=GRE-TUN managed UDP companions for HAProxy TCP forwards
After=network-online.target haproxy.service
Wants=network-online.target
[Service]
Type=oneshot
ExecStart=/bin/bash $INSTALL_BIN --service haproxy-udp-sync
RemainAfterExit=yes
[Install]
WantedBy=multi-user.target
EOF_UDP_SERVICE
  # v8.8.3: non-interactive equivalent of HAProxy menu option 8.
  # It uses the existing haproxy_repair_udp() function, so no HAProxy rows,
  # target IPs, tunnel definitions, or unrelated firewall rules are modified.
  cat > "$HAPROXY_UDP_REPAIR_SERVICE_UNIT" <<EOF_UDP_REPAIR_SERVICE || return 1
[Unit]
Description=GRE-TUN HAProxy UDP automatic repair (same as menu option 8)
After=network-online.target haproxy.service
Wants=network-online.target
[Service]
Type=oneshot
ExecStart=/bin/bash $INSTALL_BIN --service haproxy-udp-repair
TimeoutStartSec=90
EOF_UDP_REPAIR_SERVICE
  # Check for rule drift every hour. The 20-second health monitor below also
  # repairs immediately when it detects that one of our managed rules vanished.
  cat > "$HAPROXY_UDP_REPAIR_TIMER_UNIT" <<EOF_UDP_REPAIR_TIMER || return 1
[Unit]
Description=Run GRE-TUN HAProxy UDP repair hourly
[Timer]
OnBootSec=2min
OnUnitActiveSec=1h
AccuracySec=20s
Persistent=true
Unit=$HAPROXY_UDP_REPAIR_SERVICE_NAME
[Install]
WantedBy=timers.target
EOF_UDP_REPAIR_TIMER
  systemctl daemon-reload >/dev/null 2>&1 || return 1
  systemctl enable "$HAPROXY_UDP_SERVICE_NAME" >/dev/null 2>&1 || return 1
  systemctl enable --now "$HAPROXY_UDP_REPAIR_TIMER_NAME" >/dev/null 2>&1 || return 1
}
haproxy_list_forwards() {
  echo -e "${C_BOLD}${C_WHITE}HAProxy forwarded ports:${C_RESET}"
  local entries proto color udp
  entries="$(haproxy_export_entries)" || return 1
  if [ -z "$entries" ]; then
    warn_msg "No forwarded ports found in $HAPROXY_CONFIG"
    return 0
  fi
  printf "${C_BOLD}${C_CYAN}%8s  %-15s %-12s %-8s %-6s${C_RESET}\n" "Port" "Target-IP" "Target-Port" "Protocol" "UDP"
  printf "${C_DIM}%s${C_RESET}\n" "-------------------------------------------------------------"
  while read -r port ip tport proto; do
    [ -n "${port:-}" ] || continue
    proto="$(haproxy_normalize_proto "${proto:-http}")"
    if [ "$proto" = "tcp" ]; then color="$C_YELLOW"; udp="AUTO"; else color="$C_CYAN"; udp="OFF"; fi
    printf "%8s  ${C_MAGENTA}%-15s${C_RESET} %-12s ${color}%-8s${C_RESET} %-6s\n" "$port" "$ip" "$tport" "$proto" "$udp"
  done <<< "$entries"
}
haproxy_entries_tmp() {
  local tmp
  tmp="$(mktemp)" || return 1
  haproxy_export_entries > "$tmp" || { rm -f "$tmp"; return 1; }
  echo "$tmp"
}
haproxy_add_port() {
  local raw_ports tmp port
  echo "00) Back to main menu"
  echo "Examples: 2044   |   2086 443 2052   |   2086,443,2052"
  ui_read "Enter local port(s) to add/update (comma or space separated): " raw_ports
  if is_main_menu_token "$raw_ports"; then return_main_msg; return 99; fi
  haproxy_parse_port_list "$raw_ports" || return 1
  echo
  haproxy_prompt_target_ip "Select target tunnel number or enter target IPv4" || return $?
  echo
  haproxy_prompt_protocol || return $?
  tmp="$(haproxy_entries_tmp)" || return 1
  awk -v ports="${HAP_PORTS[*]}" -v target="$HAP_TARGET_IP" -v mode="$HAP_SELECTED_PROTO" '
    BEGIN {n=split(ports,p," ");for(i=1;i<=n;i++) seen[p[i]]=1}
    !($1 in seen){print}
    END {for(i=1;i<=n;i++) print p[i],target,p[i],mode}
  ' "$tmp" > "$tmp.new" && mv -f "$tmp.new" "$tmp" || { rm -f "$tmp" "$tmp.new"; return 1; }
  haproxy_write_entries_file "$tmp" || { rm -f "$tmp"; return 1; }
  rm -f "$tmp"
  ok_msg "Applied ${#HAP_PORTS[@]} port(s) -> $HAP_TARGET_IP using $HAP_SELECTED_PROTO."
  if [ "$HAP_SELECTED_PROTO" = "tcp" ]; then
    info_msg "UDP companion forwarding was also synchronized automatically for these TCP port(s)."
  fi
}
haproxy_change_all_ips() {
  local tmp
  tmp="$(haproxy_entries_tmp)" || return 1
  if [ ! -s "$tmp" ]; then warn_msg "No forwarded ports to update."; rm -f "$tmp"; return 0; fi
  echo "00) Back to main menu"
  haproxy_prompt_target_ip "Select new target for ALL ports (number or IPv4)" || { local rc=$?; rm -f "$tmp"; return "$rc"; }
  awk -v ip="$HAP_TARGET_IP" '{proto=$4; if(proto=="") proto="http"; print $1, ip, $3, proto}' "$tmp" > "$tmp.new" || { rm -f "$tmp" "$tmp.new"; return 1; }
  mv -f "$tmp.new" "$tmp" || { rm -f "$tmp" "$tmp.new"; return 1; }
  haproxy_write_entries_file "$tmp" || { rm -f "$tmp"; return 1; }
  rm -f "$tmp"
}
haproxy_delete_port() {
  local raw tmp port missing="" present=""
  tmp="$(haproxy_entries_tmp)" || return 1
  [[ -s $tmp ]] || { rm -f "$tmp"; warn_msg "No ports found."; return 0; }
  haproxy_list_forwards
  ui_read "Ports to delete (e.g. 30,1030 2044 | 00=back): " raw || { rm -f "$tmp"; return 99; }
  if is_main_menu_token "$raw"; then rm -f "$tmp"; return 99; fi
  haproxy_parse_port_list "$raw" || { rm -f "$tmp"; return 1; }
  local -A known=()
  while read -r port _; do known[$port]=1; done < "$tmp"
  for port in "${HAP_PORTS[@]}"; do
    if [[ -v known[$port] ]]; then present+=" $port"; else missing+=" $port"; fi
  done
  if [[ -n $missing ]]; then err_msg "Missing:$missing. Nothing deleted."; rm -f "$tmp"; return 1; fi
  confirm_yes "Delete ${#HAP_PORTS[@]} port(s):$present?" || { rm -f "$tmp"; return 99; }
  awk -v list="$present " '!index(list," "$1" ")' "$tmp" > "$tmp.new" &&
    mv "$tmp.new" "$tmp" || { rm -f "$tmp" "$tmp.new"; return 1; }
  haproxy_write_entries_file "$tmp" || { rm -f "$tmp"; return 1; }
  rm -f "$tmp"
  ok_msg "Removed:$present"
}
haproxy_change_one_ip() {
  local port tmp rc
  tmp="$(haproxy_entries_tmp)" || return 1
  if [ ! -s "$tmp" ]; then warn_msg "No forwarded ports to update."; rm -f "$tmp"; return 0; fi
  haproxy_list_forwards
  echo
  echo "00) Back to main menu"
  ui_read "Enter local port to change IP (00=menu): " port
  if is_main_menu_token "$port"; then rm -f "$tmp"; return_main_msg; return 99; fi
  validate_port "$port" || { err_msg "Invalid port."; rm -f "$tmp"; return 1; }
  if ! awk -v p="$port" '$1==p{found=1} END{exit found?0:1}' "$tmp"; then
    warn_msg "Port $port was not found."
    rm -f "$tmp"
    return 0
  fi
  haproxy_prompt_target_ip "Select new target for port $port (number or IPv4)"
  rc=$?
  if [ "$rc" -ne 0 ]; then rm -f "$tmp"; return "$rc"; fi
  awk -v p="$port" -v ip="$HAP_TARGET_IP" '{proto=$4; if(proto=="") proto="http"; if ($1==p) print $1, ip, $3, proto; else print $1, $2, $3, proto}' "$tmp" > "$tmp.new" || { rm -f "$tmp" "$tmp.new"; return 1; }
  mv -f "$tmp.new" "$tmp" || { rm -f "$tmp" "$tmp.new"; return 1; }
  haproxy_write_entries_file "$tmp" || { rm -f "$tmp"; return 1; }
  rm -f "$tmp"
}
haproxy_show_protocol_rows() {
  local entries="$1"
  local n=0 proto color udp
  printf "${C_BOLD}${C_CYAN}%4s  %8s  %-15s %-12s %-8s %-6s${C_RESET}\n" "No" "Port" "Target-IP" "Target-Port" "Protocol" "UDP"
  printf "${C_DIM}%s${C_RESET}\n" "-------------------------------------------------------------------"
  while read -r port ip tport proto; do
    [ -n "${port:-}" ] || continue
    n=$((n + 1))
    proto="$(haproxy_normalize_proto "${proto:-http}")"
    if [ "$proto" = "tcp" ]; then color="$C_YELLOW"; udp="AUTO"; else color="$C_CYAN"; udp="OFF"; fi
    printf "%4s  %8s  ${C_MAGENTA}%-15s${C_RESET} %-12s ${color}%-8s${C_RESET} %-6s\n" "$n" "$port" "$ip" "$tport" "$proto" "$udp"
  done <<< "$entries"
}
haproxy_change_protocol() {
  local tmp entries selected total port old_proto new_proto
  tmp="$(haproxy_entries_tmp)" || return 1
  entries="$(cat "$tmp")"
  if [ ! -s "$tmp" ]; then
    warn_msg "No forwarded ports found."
    rm -f "$tmp"
    return 0
  fi
  echo -e "${C_BOLD}${C_WHITE}Change HAProxy protocol:${C_RESET}"
  haproxy_show_protocol_rows "$entries"
  echo
  echo -e "${C_GREEN}0)${C_RESET} toggle protocol for ALL ports"
  echo -e "${C_DIM}00) Back to main menu${C_RESET}"
  echo
  ui_read "Choose row number to toggle protocol [number/0/00]: " selected
  if is_main_menu_token "$selected"; then rm -f "$tmp"; return_main_msg; return 99; fi
  if [ "$selected" = "0" ]; then
    awk '{proto=$4; if(proto=="") proto="http"; if(proto=="tcp") proto="http"; else proto="tcp"; print $1, $2, $3, proto}' "$tmp" > "$tmp.new" || { rm -f "$tmp" "$tmp.new"; return 1; }
    mv -f "$tmp.new" "$tmp" || { rm -f "$tmp" "$tmp.new"; return 1; }
    haproxy_write_entries_file "$tmp" || { rm -f "$tmp"; return 1; }
    rm -f "$tmp"
    ok_msg "Protocol toggled for all HAProxy ports; UDP companions were synchronized automatically."
    return 0
  fi
  [[ "$selected" =~ ^[0-9]+$ ]] || { err_msg "Invalid selection."; rm -f "$tmp"; return 1; }
  total="$(wc -l < "$tmp" | tr -d ' ')"
  if [ "$selected" -lt 1 ] || [ "$selected" -gt "$total" ]; then
    err_msg "Selected row not found."
    rm -f "$tmp"
    return 1
  fi
  port="$(awk -v n="$selected" 'NR==n{print $1}' "$tmp")"
  old_proto="$(awk -v n="$selected" 'NR==n{print $4}' "$tmp")"
  old_proto="$(haproxy_normalize_proto "${old_proto:-http}")"
  new_proto="$(haproxy_toggle_proto "$old_proto")"
  awk -v n="$selected" -v newp="$new_proto" '{proto=$4; if(proto=="") proto="http"; if(NR==n) proto=newp; print $1, $2, $3, proto}' "$tmp" > "$tmp.new" || { rm -f "$tmp" "$tmp.new"; return 1; }
  mv -f "$tmp.new" "$tmp" || { rm -f "$tmp" "$tmp.new"; return 1; }
  haproxy_write_entries_file "$tmp" || { rm -f "$tmp"; return 1; }
  rm -f "$tmp"
  if [ "$new_proto" = "tcp" ]; then
    ok_msg "Port $port protocol changed: $old_proto -> $new_proto (UDP companion added)."
  else
    ok_msg "Port $port protocol changed: $old_proto -> $new_proto (managed UDP companion removed)."
  fi
}
haproxy_optimize_websocket_nolog() {
  local tmp count
  tmp="$(haproxy_entries_tmp)" || return 1
  if [ ! -s "$tmp" ]; then
    warn_msg "No forwarded ports found to optimize."
    rm -f "$tmp"
    return 0
  fi
  count="$(wc -l < "$tmp" | tr -d ' ')"
  info_msg "Checking managed entries. Existing custom timeouts and logging are preserved."
  haproxy_write_entries_file "$tmp" || { rm -f "$tmp"; return 1; }
  rm -f "$tmp"
  ok_msg "Configuration validated and reloaded."
}
# Return success only when every HAProxy TCP row has all four managed UDP
# companion rules installed for its currently resolved tunnel path. This check
# never deletes/reorders firewall rules and is safe to call frequently.
haproxy_run_action() {
  local rc=0 HAP_BASE=""
  if [[ $1 != haproxy_list_forwards ]]; then
    local tool
    for tool in python3 iptables iptables-restore flock; do command -v "$tool" >/dev/null || { err_msg "Missing $tool"; return 1; }; done
    if ! haproxy_is_installed; then
      confirm_yes "Install HAProxy?" && haproxy_install_package || return 0
    fi
    HAP_BASE="$(hap_digest)" || return 1
  fi
  "$@" || rc=$?
  [[ $rc != 99 ]] || return 99
  ((rc == 0)) || err_msg "Operation failed. Review the messages above."
  pause
  return 0
}
haproxy_menu() {
  while true; do
    show_header "HAProxy Port Forward Manager"
    ui_option 1 "List forwarded ports"
    ui_option 2 "Add or update ports" "$C_GREEN"
    ui_option 3 "Change all targets" "$C_YELLOW"
    ui_option 4 "Remove ports" "$C_RED"
    ui_option 5 "Change a single target"
    ui_option 6 "Switch TCP / HTTP"
    ui_option 7 "Validate and reload HAProxy"
    ui_option 8 "Repair UDP forwarding"
    ui_option 00 "Back" "$C_DIM"
    echo
    ui_read "Choose HAProxy option [1-8/00]: " HAP_CHOICE || return 99
    case "$HAP_CHOICE" in
      1) haproxy_run_action haproxy_list_forwards || return 0 ;;
      2) haproxy_run_action haproxy_add_port || return 0 ;;
      3) haproxy_run_action haproxy_change_all_ips || return 0 ;;
      4) haproxy_run_action haproxy_delete_port || return 0 ;;
      5) haproxy_run_action haproxy_change_one_ip || return 0 ;;
      6) haproxy_run_action haproxy_change_protocol || return 0 ;;
      7) haproxy_run_action haproxy_optimize_websocket_nolog || return 0 ;;
      8) haproxy_run_action haproxy_repair_udp || return 0 ;;
      00) return_main_msg; return 0 ;;
      *) err_msg "Invalid option"; sleep 1 ;;
    esac
  done
}
# -----------------------------
# Performance, capacity, and v11 migration tools
# -----------------------------
performance_status() {
  local mem_kb cpu_count nofile configured_maxconn conntrack_now="N/A" conntrack_max="N/A" congestion="N/A" qdisc="N/A"
  mem_kb="$(awk '/^MemTotal:/ {print $2}' /proc/meminfo 2>/dev/null || echo 0)"
  cpu_count="$(nproc 2>/dev/null || echo 1)"
  nofile="$(ulimit -n 2>/dev/null || echo unknown)"
  configured_maxconn="$(haproxy_configured_maxconn)"
  configured_maxconn="${configured_maxconn:-automatic / not set}"
  [ -r /proc/sys/net/netfilter/nf_conntrack_count ] && conntrack_now="$(cat /proc/sys/net/netfilter/nf_conntrack_count)"
  [ -r /proc/sys/net/netfilter/nf_conntrack_max ] && conntrack_max="$(cat /proc/sys/net/netfilter/nf_conntrack_max)"
  [ -r /proc/sys/net/ipv4/tcp_congestion_control ] && congestion="$(cat /proc/sys/net/ipv4/tcp_congestion_control)"
  [ -r /proc/sys/net/core/default_qdisc ] && qdisc="$(cat /proc/sys/net/core/default_qdisc)"
  show_header "Performance / Capacity Status"
  printf "CPU cores                 : %s\n" "$cpu_count"
  printf "RAM                       : %s MiB\n" "$((mem_kb / 1024))"
  printf "Current shell open files  : %s\n" "$nofile"
  printf "HAProxy configured maxconn: %s\n" "$configured_maxconn"
  printf "Conntrack usage           : %s / %s\n" "$conntrack_now" "$conntrack_max"
  printf "TCP congestion / qdisc    : %s / %s\n" "$congestion" "$qdisc"
  echo
  echo "Note: HAProxy maxconn is a ceiling, not guaranteed capacity; RAM, CPU, file descriptors,"
  echo "conntrack, backend capacity, RTT, and packet loss determine the real limit."
  echo "A single backend IP:port can also hit the local ephemeral-port ceiling; use multiple"
  echo "backend IPs or source IPs when you truly need more than about 60k concurrent backend sockets."
}
apply_capacity_profile() {
  mkdir -p /etc/sysctl.d /etc/systemd/system/haproxy.service.d 2>/dev/null || true
  cat > "$PERFORMANCE_SYSCTL_FILE" <<'EOF_PERFORMANCE'
# GRETUN v12 balanced high-capacity profile. Buffer values are maxima, not pre-allocation.
fs.file-max = 8388608
net.core.somaxconn = 131072
net.core.netdev_max_backlog = 131072
net.core.rmem_max = 33554432
net.core.wmem_max = 33554432
net.ipv4.tcp_rmem = 4096 131072 33554432
net.ipv4.tcp_wmem = 4096 131072 33554432
net.ipv4.tcp_max_syn_backlog = 131072
net.ipv4.ip_local_port_range = 1024 65535
net.ipv4.tcp_max_tw_buckets = 2000000
net.ipv4.tcp_fin_timeout = 20
net.ipv4.tcp_keepalive_time = 300
net.ipv4.tcp_keepalive_intvl = 30
net.ipv4.tcp_keepalive_probes = 5
net.ipv4.tcp_tw_reuse = 1
EOF_PERFORMANCE
  if [ -e /proc/sys/net/netfilter/nf_conntrack_max ]; then
    echo 'net.netfilter.nf_conntrack_max = 2097152' >> "$PERFORMANCE_SYSCTL_FILE"
  fi
  sysctl -p "$PERFORMANCE_SYSCTL_FILE" || { err_msg "Kernel rejected one or more settings."; return 1; }
  systemctl daemon-reload >/dev/null 2>&1 || true
  if systemctl is-active --quiet haproxy 2>/dev/null; then
    systemctl reload haproxy >/dev/null 2>&1 || systemctl restart haproxy >/dev/null 2>&1 || true
  fi
  ok_msg "Balanced capacity profile applied. Existing tunnel addresses/routes were not changed."
}
enable_bbr_profile() {
  if ! modprobe tcp_bbr >/dev/null 2>&1 || [ ! -d /sys/module/tcp_bbr ]; then
    err_msg "This kernel does not provide tcp_bbr. No congestion-control setting was changed."
    return 1
  fi
  cat > /etc/sysctl.d/99-gretun-bbr.conf <<'EOF_BBR'
net.core.default_qdisc = fq
net.ipv4.tcp_congestion_control = bbr
EOF_BBR
  if ! sysctl -p /etc/sysctl.d/99-gretun-bbr.conf >/dev/null 2>&1; then
    err_msg "Kernel rejected BBR settings; inspect /etc/sysctl.d/99-gretun-bbr.conf."
    return 1
  fi
  ok_msg "BBR + fq enabled for TCP traffic (including HAProxy). GRE and WireGuard encapsulation do not use TCP congestion control."
}
cleanup_removed_v11_features() {
  echo "This removes legacy WSS, Vira7, ViraTCP, and aggregate services/configs from this server."
  echo "Normal GRE, GRE Plus, WireGuard, HAProxy, and their logs are not removed."
  if ! confirm_yes "Continue with legacy cleanup?"; then
    echo "Cancelled."
    return 0
  fi
  local ids id unit ifc
  ids="$(vira7_collect_ids || true)"
  while IFS= read -r id; do [ -n "$id" ] && vira7_remove_one_tunnel "$id"; done <<< "$ids"
  ids="$(viratcp_collect_ids || true)"
  while IFS= read -r id; do [ -n "$id" ] && viratcp_remove_one_tunnel "$id"; done <<< "$ids"
  ids="$(aggregate_collect_ids || true)"
  while IFS= read -r id; do [ -n "$id" ] && aggregate_remove_profile "$id"; done <<< "$ids"
  ids="$(wss_collect_ids || true)"
  while IFS= read -r id; do [ -n "$id" ] && wss_remove_one "$id"; done <<< "$ids"
  while read -r unit _; do
    [[ "$unit" == vira7-tunnel@*.service || "$unit" == viratcp-tunnel@*.service || "$unit" == gretun-aggregate@*.service || "$unit" == gretun-wss@*.service ]] || continue
    systemctl disable --now "$unit" >/dev/null 2>&1 || true
  done < <(systemctl list-units --all --plain --no-legend 'vira7-tunnel@*.service' 'viratcp-tunnel@*.service' 'gretun-aggregate@*.service' 'gretun-wss@*.service' 2>/dev/null || true)
  rm -f "$VIRA7_SERVICE_TEMPLATE" "$VIRATCP_SERVICE_TEMPLATE" "$AGG_SERVICE_TEMPLATE" "$VIRA7_BINARY" "$VIRATCP_BINARY" "$WSS_SERVICE_TEMPLATE" "$WSS_BINARY"
  rm -rf "$VIRA7_CONFIG_DIR" "$VIRATCP_CONFIG_DIR" "$AGG_CONFIG_DIR" "$WSS_CONFIG_DIR"
  systemctl daemon-reload >/dev/null 2>&1 || true
  ok_msg "Legacy WSS, Vira, and aggregate installation files were removed."
}
performance_menu() {
  while true; do
    show_header "Performance and maintenance"
    ui_option 1 "Capacity status"
    ui_option 2 "Apply balanced profile"
    ui_option 3 "Enable BBR and fq"
    ui_option 4 "Remove legacy WSS / Vira / aggregate" "$C_RED"
      ui_option 00 "Back" "$C_DIM"
    local choice
    ui_read "Choose [1-4/00]: " choice || return 99
    case "$choice" in
      1) performance_status; pause ;;
      2) if confirm_yes "Apply the balanced capacity profile?"; then apply_capacity_profile; fi; pause ;;
      3) if confirm_yes "Enable BBR + fq?"; then enable_bbr_profile || true; fi; pause ;;
      4) run_maintenance_action cleanup_removed_v11_features; pause ;;
      00) return_main_msg; return 0 ;;
      *) err_msg "Invalid option"; sleep 1 ;;
    esac
  done
}
# Persistent allow-only UFW sync. Never start, stop, reset or reload UFW.
GRETUN_FW_DIR=/var/lib/gretun-manager/firewall
fw_inventory() (
  local dir="$1" kind folder f id iface src dst files
  : > "$dir/links" || return 1
  for kind in gre greplus wireguard; do
    case "$kind" in
      gre) folder=$GRE_CONFIG_DIR ;;
      greplus) folder=$GREPLUS_CONFIG_DIR ;;
      wireguard) folder=$WG_META_DIR ;;
    esac
    files=("$folder"/tunnel-*.conf)
    if [[ $kind == gre && -f $GRE_LEGACY_CONF_FILE && ! -f $folder/tunnel-1.conf ]]; then files+=("$GRE_LEGACY_CONF_FILE"); fi
    for f in "${files[@]}"; do
      [[ -e $f ]] || continue
      id=${f##*/tunnel-}; id=${id%.conf}
      if [[ $f == "$GRE_LEGACY_CONF_FILE" ]]; then id=1; fi
      validate_tunnel_id "$id" || { err_msg "Invalid tunnel file: $f"; return 1; }
      case "$kind" in
        gre)
          gre_load_config "$id" || return 1
          iface="gre$id"; src="${LOCAL_GRE_IP:-}"; dst="${REMOTE_GRE_IP:-}" ;;
        greplus)
          greplus_load_config "$id" || return 1
          iface="greplus$id"; src="${LOCAL_GREPLUS_IP:-}"; dst="${REMOTE_GREPLUS_IP:-}" ;;
        wireguard)
          wg_load_meta "$id" || return 1
          [[ -n ${REMOTE_WG_PUBLIC_KEY:-} ]] || continue
          iface="wgtun$id"; src="${LOCAL_WG_IP:-}"; dst="${REMOTE_WG_IP:-}" ;;
      esac
      src=${src%%/*}; dst=${dst%%/*}
      validate_ipv4 "$src" && validate_ipv4 "$dst" && [[ $src != "$dst" ]] || { err_msg "Invalid inner IP in $f"; return 1; }
      if [[ $kind == wireguard ]]; then
        validate_ipv4 "$WG_ENDPOINT_IP" && validate_port "$LOCAL_WG_PORT" && validate_port "$REMOTE_WG_PORT" || return 1
        printf '%s %s %s %s %s %s %s\n' "$iface" "$src" "$dst" "$WG_ENDPOINT_IP" "$LOCAL_WG_PORT" "$REMOTE_WG_PORT" "${WG_TRANSPORT_IFACE:--}" >> "$dir/links" || return 1
      else
        validate_ipv4 "$LOCAL_PUBLIC_IP" && validate_ipv4 "$REMOTE_PUBLIC_IP" || return 1
        printf '%s %s %s %s %s\n' "$iface" "$src" "$dst" "$LOCAL_PUBLIC_IP" "$REMOTE_PUBLIC_IP" >> "$dir/links" || return 1
      fi
    done
  done
  for id in $(gt_list); do
    gt_read "$id" || return 1
    echo "$id $gt_src $gt_dst $gt_local $gt_peer $gt_port $gt_role" >> "$dir/links" || return 1
  done
  for id in $(vx_ids); do
    vx_read "$id" || return 1
    echo "vxplus$id $vx_src $vx_dst $vx_local $vx_peer $vx_port" >> "$dir/links" || return 1
  done
  haproxy_export_entries > "$dir/ports" || return 1
)
fw_ufw() (
  local mode="$1" tmp
  command -v ufw >/dev/null || { err_msg "UFW is not installed. No UFW changes."; return 1; }
  umask 077
  tmp="$(mktemp -d)" || return 1
  trap 'rm -rf "$tmp"' EXIT
  if [[ $mode != preview ]]; then
    mkdir -p "$GRETUN_FW_DIR" || return 1
    exec 6>"$GRETUN_FW_DIR/sync.lock" || return 1
    flock -w 15 6 || return 1
  fi
  fw_inventory "$tmp" || { err_msg "Inventory error. No UFW changes."; return 1; }
  LC_ALL=C python3 - "$mode" "$tmp" "$GRETUN_FW_DIR" <<'PYUFW'
import sys,os,re,subprocess as sp,ipaddress,shlex,json,hashlib,shutil
from pathlib import Path
mode,work,base=sys.argv[1:]
work=Path(work); base=Path(base)
def stop(reason): sys.exit('Firewall: '+reason)
def cmd(*args,optional=False):
 try:
  r=sp.run(args,stdout=sp.PIPE,stderr=sp.STDOUT,text=True,timeout=30,stdin=sp.DEVNULL)
 except (OSError,sp.TimeoutExpired) as e:
  if optional:return ''
  stop(str(e))
 if r.returncode:
  if args[0]=='ufw' and 'prepend' in args and 'rule already exists' in r.stdout.lower():return r.stdout
  if optional:return ''
  stop(r.stdout.strip() or 'command failed: '+args[0])
 return r.stdout
def ufw(*args):return cmd('ufw',*args)
def port(v):
 if not v.isdecimal() or not 1<=int(v)<=65535:stop('bad port '+v)
 return str(int(v))
def ip(v):return str(ipaddress.ip_address(v))
def save(path,obj):
 tmp=path.with_suffix('.tmp')
 tmp.write_text(json.dumps(obj,sort_keys=True)); os.replace(tmp,path)
def status():
 m=re.search(r'^Status: (active|inactive)\b',ufw('status'),re.M)
 if not m:stop('Cannot establish UFW status')
 return m[1]
initial=status()
state=base/'managed.json'
owned=json.loads(state.read_text()) if state.exists() else {}
session=os.getenv('SSH_CONNECTION','').split()
ports=set()
source=os.getenv('GRETUN_SSH_FROM','').strip()
if len(session)==4:
 ports.add(port(session[3]))
 source=source or session[0]
listeners=cmd('ss','-H','-ltnp',optional=True)
for line in listeners.splitlines():
 fields=line.split()
 if len(fields)>4 and '"sshd"' in line:
  ports.add(port(fields[3].rsplit(':',1)[-1]))
if not ports or '"sshd"' not in listeners:
 for p in re.findall(r'^port\s+(\d+)$',cmd('sshd','-T',optional=True),re.M):ports.add(port(p))
if not ports:stop('Cannot detect SSH port. Run from an SSH session; no rules changed.')
if not source and (base/'ssh-source').exists():source=(base/'ssh-source').read_text().strip()
if not source:stop('No SSH client IP. Use SSH or set GRETUN_SSH_FROM to a trusted admin IP/CIDR.')
if source!='any':
 source=str(ipaddress.ip_network(source,strict=False)) if '/' in source else ip(source)
if len(session)==4 and source!='any' and ipaddress.ip_address(session[0]) not in ipaddress.ip_network(source,strict=False):
 stop('Admin range excludes the current SSH client.')
ssh={}; rules={}
def add(text,kind='link'):
 key='gretun-'+kind+'-'+hashlib.sha256(text.encode()).hexdigest()[:16]
 (ssh if kind=='ssh' else rules)[key]=text
for p in sorted(ports,key=int):add(f'allow in proto tcp from {source} to any port {p}','ssh')
peers={}
for line in (work/'links').read_text().splitlines():
 iface,src,dst,*extra=line.split()
 if not re.fullmatch('(greplus|gre|wgtun|tinc|wstun|sshtun|vxplus)[0-9]+',iface):stop('invalid interface')
 src=ip(src);dst=ip(dst);peers[dst]=(iface,src)
 # Both addresses and the tunnel interface are mandatory. Put before private-network denies.
 add(f'allow out on {iface} from {src} to {dst}')
 add(f'allow in on {iface} from {dst} to {src}')
 if iface.startswith('vxplus'):
  a,b,p=ip(extra[0]),ip(extra[1]),port(extra[2])
  add(f'allow in proto udp from {b} to {a} port {p}')
  add(f'allow out proto udp from {a} to {b} port {p}')
 elif iface.startswith(('tinc','wstun','sshtun')):
  a,b,p=ip(extra[0]),ip(extra[1]),port(extra[2])
  if extra[3]=='2':add(f'allow in proto tcp from {b} to {a} port {p}')
  else:add(f'allow out proto tcp from {a} to {b} port {p}')
 elif iface.startswith('gre'):
  a,b=map(ip,extra)
  add(f'allow in proto gre from {b} to {a}')
  add(f'allow out proto gre from {a} to {b}')
 else:
  peer,local,remote,parent=extra
  peer=ip(peer);local=port(local);remote=port(remote)
  if parent!='-' and not re.fullmatch(r'gre(?:plus)?[0-9]+',parent):stop('invalid WG parent')
  bind='' if parent=='-' else ' on '+parent
  add(f'allow in{bind} proto udp from {peer} to any port {local}')
  add(f'allow out{bind} proto udp from any to {peer} port {remote}')
for line in (work/'ports').read_text().splitlines():
 p,target,t,proto=line.split()
 p=port(p);t=port(t);target=ip(target)
 if p in ports:stop('HAProxy conflicts with SSH on TCP '+p+'. No changes.')
 add(f'allow in proto tcp from 0.0.0.0/0 to any port {p}','hap')
 if target in peers:
  iface,src=peers[target]
  add(f'allow out on {iface} proto tcp from {src} to {target} port {t}','hap')
 if proto=='tcp':
  # UDP DNAT occurs before FORWARD. No UDP listener on the public host.
  if target in peers:
   iface,_=peers[target]
   add(f'route allow out on {iface} proto udp from any to {target} port {t}','hap')
  else:
   add(f'route allow proto udp from any to {target} port {t}','hap')
foreign=set()
def snapshot():
 out={}
 foreign.clear()
 for line in ufw('show','added').splitlines():
  line=line.strip()
  if not line.startswith('ufw '):continue
  args=shlex.split(line)[1:]
  if 'comment' not in args:
   foreign.add(tuple(args));continue
  idx=args.index('comment')
  if len(args)!=idx+2:continue
  tag=args[-1]
  if re.fullmatch('gretun-(link|hap|ssh)-[0-9a-f]{16}',tag):out[tag]=args[:idx]
  else:foreign.add(tuple(args[:idx]))
 return out
def syntax(text,tag):
 a=text.split(); prefix=['route'] if a[0]=='route' else []
 return prefix+['prepend']+a[len(prefix):]+['comment',tag]
seen=snapshot()
todo={k:v for k,v in {**ssh,**rules}.items() if k not in seen}
stale={k:v for k,v in owned.items() if k not in rules and k in seen and seen[k]==v and re.fullmatch('gretun-(link|hap)-[0-9a-f]{16}',k)}
print('UFW:',initial,'| SSH TCP:',','.join(sorted(ports)),'| admin source:',source,flush=True)
print('Tunnel peers:',len(peers),'| desired rules:',len(ssh)+len(rules),'| missing tags:',len(todo),'| obsolete owned:',len(stale),flush=True)
if mode=='preview':
 for k,v in todo.items():print('+',v)
 for k,v in stale.items():print('-',*v)
 sys.exit()
# Dry-run first; unsupported syntax must never trigger activation or a reset.
for k,v in todo.items():ufw('--dry-run',*syntax(v,k))
skipped=set()
for group in [ssh,rules]:
 changed=False
 for k,v in group.items():
  if k not in todo:continue
  result=ufw(*syntax(v,k))
  if 'Skipping' in result or 'already exists' in result.lower():
   skipped.add(k); print('Existing equivalent rule retained; check its order:',v)
  changed=True
 if changed:seen=snapshot()
 for k in group:
  if k not in seen and k not in skipped:
   # Duplicate rules can be skipped by UFW. Never claim or remove an untagged rule.
   stop('Cannot verify '+group[k]+'. Existing policy preserved; inspect ufw show added.')
 if group is ssh:
  (base/'ssh-source').write_text(source+'\n')
# Save canonical UFW forms. Only delete unchanged entries previously verified as ours.
for k in rules:
 if k in seen:owned[k]=seen[k]
save(state,owned)
for k,old in stale.items():
 if snapshot().get(k)!=old:continue
 if any(old[i]=='port' and old[i+1] in ports for i in range(len(old)-1)) and 'tcp' in old:
  stop('Retaining rule that could cover the current SSH port. Review manually.')
 if tuple(old) in foreign:stop("Duplicate external rule found; review before cleanup")
 route=['route'] if old[0]=='route' else []
 if old[len(route):len(route)+1]!=['allow']:stop('unexpected rule type')
 ufw(*route,'delete',*old[len(route):])
seen=snapshot()
if (set(ssh)|set(rules))-set(seen)-skipped or set(stale)&set(seen):stop('verification failed. Check ufw show added.')
save(state,{k:seen[k] for k in rules if k in seen})
if status()!=initial:stop('UFW status changed externally. Check the host.')
print('UFW state unchanged:',initial,'| existing equivalents:',len(skipped))
PYUFW
)
fw_auto() {
  [[ -f "$GRETUN_FW_DIR/automatic" ]] || return 0
  fw_ufw apply || { err_msg "UFW sync failed. Check menu 10."; return 1; }
}
fw_menu() {
  show_header "UFW / SSH protection"
  ui_option 1 "Preview firewall rules"
  ui_option 2 "Sync rules now and after edits"
  ui_option 3 "Stop sync and keep existing rules"
  ui_option 00 "Back" "$C_DIM"
  echo "Never enables, disables, resets or reloads UFW."
  warn_msg "Keep your current SSH session open and verify a second login."
  if [[ -f "$GRETUN_FW_DIR/automatic" ]]; then ok_msg "Automatic sync: on"; else info_msg "Automatic sync: off"; fi
  local choice input
  ui_read "Choose: " choice || return 99
  if [[ $choice == 1 || $choice == 2 ]]; then
    echo "SSH source: Enter = current SSH client, or enter a trusted IP/CIDR."
    echo "Only type any if SSH should be reachable from ALL addresses."
    ui_read "SSH source [Enter=current, 00=back]: " input || return 99
    [[ $input != 00 ]] || return 99
    if [[ -n $input ]]; then local -x GRETUN_SSH_FROM="$input"; fi
  fi
  case "$choice" in
    1) fw_ufw preview ;;
    2) fw_ufw preview || return 1
       echo "SSH access follows the displayed admin source. Existing SSH rules are kept."
       confirm_yes "Apply these UFW rules and sync future edits?" || return 99
       fw_ufw apply && touch "$GRETUN_FW_DIR/automatic" || return 1 ;;
    3) rm -f "$GRETUN_FW_DIR/automatic" ;;
    *) return 99 ;;
  esac
}

# Only the fixed manager path on main is eligible for updates.
github_fetch_manager() {
  python3 - "$1" "$APP_VERSION" <<'PYUPDATE'
import base64, hashlib, json, re, subprocess, sys, time
from pathlib import Path
def version(v):
    return tuple(map(int,v.split(".")))
def main():
    url = "https://api.github.com/repos/0fariid0/GRE-TUN/contents/GRETUN.sh?ref=main&fresh=" + str(time.time_ns())
    obj = json.loads(subprocess.check_output([
        "curl","-q","-fsS","--proto","=https","--connect-timeout","6","--max-time","20",
        "--retry","1","--max-filesize","5000000","-H","Cache-Control: no-cache, no-store, max-age=0",
        "-H","Pragma: no-cache",url]))
    sha = obj["sha"]
    if obj["type"]!="file" or obj["path"]!="GRETUN.sh" or obj["encoding"]!="base64":
        raise ValueError("unexpected GitHub response")
    if not re.fullmatch("[0-9a-f]{40}",sha) or not 1 <= obj["size"] <= 1048576:
        raise ValueError("unexpected file metadata")
    data = base64.b64decode("".join(obj["content"].split()),validate=True)
    identity = b"blob %d\0" % len(data) + data
    if len(data)!=obj["size"] or hashlib.sha1(identity).hexdigest()!=sha:
        raise ValueError("file verification failed")
    m = re.search(rb'^APP_VERSION="([0-9]+\.[0-9]+\.[0-9]+)"$',data,re.M)
    if not m or not data.startswith(b"#!/bin/bash\n") or not data.rstrip().endswith(b"# END GRE-TUN MANAGER"):
        raise ValueError("incomplete or unsupported manager")
    ver = version(m[1].decode())
    print("GitHub main  |  GRETUN.sh  |  v"+m[1].decode())
    if ver < version(sys.argv[2]):
        raise ValueError("GitHub is older than this menu. Downgrade skipped.")
    Path(sys.argv[1]).write_bytes(data)
try:
    main()
except Exception as exc:
    sys.exit("Update failed: "+str(exc))
PYUPDATE
}
github_stage_manager() (
  local work
  command -v curl >/dev/null && command -v python3 >/dev/null && command -v flock >/dev/null ||
    { err_msg "Update requires curl, python3 and flock."; return 1; }
  work="$(mktemp -d)" || return 1
  trap 'rm -rf -- "$work"' EXIT
  info_msg "Checking 0fariid0/GRE-TUN on GitHub..."
  github_fetch_manager "$work/GRETUN.sh" || return 1
  /bin/bash -n "$work/GRETUN.sh" || return 1
  exec 9>/run/gretun-edit.lock || return 1
  flock -n 9 || { err_msg "Another edit is running."; return 1; }
  install_manager_binary "$work/GRETUN.sh" || return 1
)
github_update() {
  github_stage_manager || { err_msg "Update cancelled. Keeping this menu."; return 1; }
  exec /bin/bash "$INSTALL_BIN"
}

show_menu() {
  show_header "Tunnels"
  ui_option 1 "Create or update" "$C_GREEN"
  ui_option 2 "Remove selected tunnels" "$C_RED"
  ui_option 3 "Reset all tunnels" "$C_YELLOW"
  ui_group "Tests"
  ui_option 4 "Ping"
  ui_option 5 "Throughput"
  ui_group "Management"
  ui_option 6 "HAProxy port forwarding"
  ui_option 7 "Diagnostics and logs"
  ui_option 8 "Performance and maintenance"
  ui_option 9 "Tunnel details"
  ui_option 10 "UFW and SSH"
  echo
  ui_option 0 "Exit" "$C_DIM"
  echo
  printf '  %b[88]  Update from GitHub%b\n\n' "$C_DIM" "$C_RESET"
  ui_read "Choose [0-10/88]: " CHOICE || exit 0
  case "$CHOICE" in
    1) ui_action menu_config_tunnel ;;
    2) ui_action run_maintenance_action remove_tun ;;
    3) ui_action run_maintenance_action reset_all_tunnels ;;
    4) ui_action test_tunnels_menu ;;
    5) ui_action tunnel_speed_test_menu ;;
    6) haproxy_menu || true ;;
    7) diagnostics_menu || true ;;
    8) performance_menu || true ;;
    9) ui_action list_saved_tunnels ;;
    10) ui_action fw_menu ;;
    88) ui_action github_update ;;
    00) return_main_msg ;;
    0) echo "Bye"; exit 0 ;;
    *) err_msg "Invalid option"; sleep 1 ;;
  esac
}
### Script entry
if [[ ${1:-} == --vx-start || ${1:-} == --vx-watch || ${1:-} == --vx-drop ]]; then
  ensure_root
  validate_tunnel_id "${2:-}" || exit 1
  case "$1" in
    --vx-start) vx_start "$2" ;;
    --vx-watch) vx_watch "$2" ;;
    --vx-drop) vx_drop "$2" ;;
  esac
  exit $?
fi
if [[ ${1:-} == --link-fw ]]; then
  ensure_root
  gt_rules "${2:-}" || exit 1
  exit 0
fi
if [[ ${1:-} == --firewall-preview || ${1:-} == --firewall-sync ]]; then
  ensure_root
  if [[ $1 == --firewall-preview ]]; then fw_ufw preview
  else fw_ufw apply && touch "$GRETUN_FW_DIR/automatic" || exit 1; fi
  exit $?
fi
if [[ ${1:-} == --diagnose-greplus ]]; then
  ensure_root
  gp_diagnose "${2:-}"
  exit $?
fi
if [[ ${1:-} == --install ]]; then
  ensure_root
  for cmd in ip tc ping iptables iptables-restore flock python3 systemctl; do
    command -v "$cmd" >/dev/null || { err_msg "Missing $cmd"; exit 1; }
  done
  /bin/bash "${BASH_SOURCE[0]}" --check || exit 1
  install_manager_binary || exit 1
  info_msg "UFW rules: use menu 10, option 2 to sync existing links and automatic edits. UFW activation is never performed."
  ok_msg "Installed $INSTALL_BIN. Running supervisors keep their current code until their next restart."
  exit 0
fi
if [[ ${1:-} == --check ]]; then
  rc=0
  for cmd in ip tc ping iptables iptables-restore flock python3 systemctl; do
    command -v "$cmd" >/dev/null || { err_msg "Missing $cmd"; rc=1; }
  done
  for id in $(gt_list); do (gt_read "$id") || { err_msg "Invalid $id"; rc=1; }; done
  for id in $(vx_ids); do (vx_read "$id") || { err_msg "Invalid vxplus$id"; rc=1; }; done
  for folder in "$GRE_CONFIG_DIR" "$GREPLUS_CONFIG_DIR" "$WG_META_DIR"; do
    for file in "$folder"/tunnel-*.conf; do
      [[ -e $file ]] || continue
      (load_values "$file" && validate_tunnel_id "${TUNNEL_ID:-}" && [[ ${ROLE:-} == [12] ]]) || { err_msg "Check metadata: $file"; rc=1; }
    done
  done
  if [[ -f $HAPROXY_CONFIG ]]; then
    haproxy -c -f "$HAPROXY_CONFIG" || rc=1
    haproxy_export_entries || rc=1
    if ((rc==0)); then udp_reconcile preview || rc=1; fi
  fi
  if ((rc==0)); then ok_msg "Local checks passed. No changes made."; fi
  exit "$rc"
fi
if [[ "${1:-}" == "--fix-wg-port" ]]; then
  ensure_root
  run_maintenance_action wg_fix_peer_port "${2:-}" "${3:-}"
  exit $?
fi
if [[ "${1:-}" == "--service" ]]; then
  case "${2:-}" in
    start-gre)
      ensure_root
      gre_service_start "${3:-}"
      exit $?
      ;;
    supervise-gre)
      ensure_root
      gre_supervisor "${3:-}"
      exit $?
      ;;
    supervise-greplus)
      ensure_root
      greplus_supervisor "${3:-}"
      exit $?
      ;;
    health-check-all)
      ensure_root
      tunnel_health_check_all
      exit $?
      ;;
    start)
      # Backward compatibility with older gre-tunnel@ service template.
      ensure_root
      gre_service_start "${3:-}"
      exit $?
      ;;
    prepare-wg)
      ensure_root
      wg_service_preflight "${3:-}"
      exit $?
      ;;
    firewall-wg)
      ensure_root
      wg_apply_firewall_rules "${3:-}"
      exit $?
      ;;
    haproxy-udp-sync)
      ensure_root
      haproxy_sync_udp_rules
      exit $?
      ;;
    haproxy-udp-repair)
      ensure_root
      haproxy_periodic_udp_repair
      exit $?
      ;;
    *)
      echo "Unknown service command. Use --service prepare-wg <id>, supervise-gre <id>, supervise-greplus <id>, health-check-all, haproxy-udp-sync, or haproxy-udp-repair." >&2
      exit 1
      ;;
  esac
fi
ensure_root
while true; do
  show_menu
done
# END GRE-TUN MANAGER
