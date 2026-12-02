#!/usr/bin/env bash
# v2node-rs installer for XiaoBoard, Xboard and V2Board nodes.
#
#   bash <(curl -fsSL https://raw.githubusercontent.com/nfft894htno32/v2node-rs/main/scripts/install.sh) \
#       --panel xiaoboard --api-host 'https://panel.example.com' --node-id 1 --api-key 'TOKEN'
#
# Options:
#   --panel      xiaoboard | xboard | v2board   (default: xiaoboard)
#   --api-host   panel API URL
#   --node-id    node ID on the panel
#   --api-key    node communication key (server token)
#   --node-type  original V2Board only: vmess | trojan | shadowsocks
#   --mode       docker | systemd   (default: docker)
#   --cert-dir   host certificate directory to mount into Docker (optional)
#   --version    release tag, e.g. v0.1.0 (default: latest)
#   --replace    replace existing nodes instead of adding to them
#   --bbr        enable TCP BBR
#   -y           non-interactive
#
# The --api-host / --node-id / --api-key flags match the v2node installer.
set -euo pipefail

REPO="${TUNNIX_REPO:-nfft894htno32/v2node-rs}"
IMAGE="${TUNNIX_IMAGE:-ghcr.io/${REPO,,}}"
NAME="tunnix-node"
CONF_DIR="/etc/tunnix-node"
CONF="$CONF_DIR/config.json"
DATA_DIR="/var/lib/tunnix-node"
BIN_DIR="/usr/local/tunnix-node"
COMPOSE_DIR="/opt/tunnix-node"
MANAGER="/usr/bin/tunnix"

red() { printf '\033[31m%s\033[0m\n' "$*"; }
green() { printf '\033[32m%s\033[0m\n' "$*"; }
yellow() { printf '\033[33m%s\033[0m\n' "$*"; }
die() { red "Error: $*" >&2; exit 1; }

normalize_sha256_hex() {
    local raw="${1:-}"
    raw="${raw//$'\r'/}"
    raw="${raw#"${raw%%[![:space:]]*}"}"
    raw="${raw%"${raw##*[![:space:]]}"}"
    raw="$(printf '%s' "$raw" | tr '[:upper:]' '[:lower:]')"
    [[ "$raw" =~ ^[0-9a-f]{64}$ ]] || die "invalid SHA256 checksum"
    printf '%s\n' "$raw"
}

parse_sha256_file() {
    local file="$1"
    local expected_name="${2:-}"
    [[ -f "$file" ]] || die "missing SHA256 checksum file: $file"

    local bsd_re='^SHA256[[:space:]]*\(([^)]+)\)[[:space:]]*=[[:space:]]*([0-9A-Fa-f]{64})$'
    local gnu_re='^([0-9A-Fa-f]{64})([[:space:]]+[* ]?(.+))?$'
    local line="" raw_hex="" entry_file="" entry_base="" digest=""
    local has_named=0
    local -a entry_hashes=()
    local -a entry_files=()

    while IFS= read -r line || [[ -n "$line" ]]; do
        line="${line//$'\r'/}"
        line="${line#"${line%%[![:space:]]*}"}"
        line="${line%"${line##*[![:space:]]}"}"
        [[ -n "$line" ]] || continue
        [[ "$line" == \#* ]] && continue

        raw_hex=""
        entry_file=""
        if [[ "$line" =~ $bsd_re ]]; then
            entry_file="${BASH_REMATCH[1]:-}"
            entry_file="${entry_file#"${entry_file%%[![:space:]]*}"}"
            entry_file="${entry_file%"${entry_file##*[![:space:]]}"}"
            [[ -n "$entry_file" ]] || die "invalid SHA256 checksum in $file"
            raw_hex="${BASH_REMATCH[2]:-}"
        elif [[ "$line" =~ $gnu_re ]]; then
            raw_hex="${BASH_REMATCH[1]:-}"
            entry_file="${BASH_REMATCH[3]:-}"
            entry_file="${entry_file#"${entry_file%%[![:space:]]*}"}"
            entry_file="${entry_file%"${entry_file##*[![:space:]]}"}"
        else
            die "invalid SHA256 checksum in $file"
        fi

        digest="$(normalize_sha256_hex "$raw_hex")"
        entry_base=""
        if [[ -n "$entry_file" ]]; then
            entry_base="$(basename -- "${entry_file#./}")"
            has_named=1
        fi
        entry_hashes+=("$digest")
        entry_files+=("$entry_base")
    done < "$file"

    local count="${#entry_hashes[@]}"
    [[ $count -gt 0 ]] || die "empty SHA256 checksum file: $file"

    local expected_base=""
    if [[ -n "$expected_name" ]]; then
        expected_base="$(basename -- "${expected_name#./}")"
    fi

    local i=0 chosen=""
    if [[ -n "$expected_base" && $has_named -eq 1 ]]; then
        local -a matched_hashes=()
        local -a bare_hashes=()
        for ((i = 0; i < count; i++)); do
            if [[ "${entry_files[$i]}" == "$expected_base" ]]; then
                matched_hashes+=("${entry_hashes[$i]}")
            elif [[ -z "${entry_files[$i]}" ]]; then
                bare_hashes+=("${entry_hashes[$i]}")
            fi
        done
        if [[ ${#matched_hashes[@]} -eq 0 ]]; then
            die "missing SHA256 checksum for $expected_base in $file"
        fi
        chosen="${matched_hashes[0]}"
        for ((i = 1; i < ${#matched_hashes[@]}; i++)); do
            [[ "${matched_hashes[$i]}" == "$chosen" ]] || die "conflicting SHA256 checksums in $file"
        done
        for ((i = 0; i < ${#bare_hashes[@]}; i++)); do
            [[ "${bare_hashes[$i]}" == "$chosen" ]] || die "conflicting SHA256 checksums in $file"
        done
        printf '%s\n' "$chosen"
        return 0
    fi

    chosen="${entry_hashes[0]}"
    for ((i = 1; i < count; i++)); do
        [[ "${entry_hashes[$i]}" == "$chosen" ]] || die "conflicting SHA256 checksums in $file"
    done
    printf '%s\n' "$chosen"
}

compute_sha256() {
    local file="$1" out=""
    if command -v sha256sum >/dev/null 2>&1; then
        out="$(sha256sum "$file")" || die "failed to compute SHA256 checksum"
    elif command -v shasum >/dev/null 2>&1; then
        out="$(shasum -a 256 "$file")" || die "failed to compute SHA256 checksum"
    else
        die "SHA256 verification requires sha256sum or shasum"
    fi
    normalize_sha256_hex "${out%%[[:space:]]*}"
}

PANEL="" API_HOST="" NODE_ID="" API_KEY="" NODE_TYPE="" MODE="" VERSION="" CERT_DIR="" CERT_DIR_EXPLICIT=0 REPLACE=0 BBR=0 YES=0 UPDATE_ONLY=0

while [[ $# -gt 0 ]]; do
    case "$1" in
        --panel|--panel-type) PANEL="${2:-}"; shift 2 ;;
        --api-host|--api_host) API_HOST="${2:-}"; shift 2 ;;
        --node-id|--node_id) NODE_ID="${2:-}"; shift 2 ;;
        --api-key|--api_key) API_KEY="${2:-}"; shift 2 ;;
        --node-type) NODE_TYPE="${2:-}"; shift 2 ;;
        --mode) MODE="${2:-}"; shift 2 ;;
        --cert-dir) CERT_DIR="${2:-}"; CERT_DIR_EXPLICIT=1; shift 2 ;;
        --version) VERSION="${2:-}"; shift 2 ;;
        --replace) REPLACE=1; shift ;;
        --bbr) BBR=1; shift ;;
        -y|--yes) YES=1; shift ;;
        --update-only) UPDATE_ONLY=1; YES=1; shift ;;
        -h|--help) sed -n '2,22p' "$0" 2>/dev/null || true; exit 0 ;;
        v[0-9]*|[0-9]*.[0-9]*) VERSION="$1"; shift ;;
        *) die "unknown option: $1" ;;
    esac
done

[[ $EUID -eq 0 ]] || die "must be run as root"
[[ "$REPO" != CHANGE_ME/* ]] || die "REPO is not configured"

case "$(uname -m)" in
    x86_64|amd64) ARCH=amd64 ;;
    aarch64|arm64) ARCH=arm64 ;;
    *) die "unsupported architecture $(uname -m) (amd64 and arm64 only)" ;;
esac

ask() { # ask VAR "prompt" [default]
    local __var="$1" __q="$2" __def="${3:-}" __ans
    if [[ -n "$__def" ]]; then read -r -p "$__q [$__def]: " __ans </dev/tty || true; else read -r -p "$__q: " __ans </dev/tty || true; fi
    printf -v "$__var" '%s' "${__ans:-$__def}"
}

pkg_install() {
    if command -v apt-get >/dev/null; then
        DEBIAN_FRONTEND=noninteractive apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq "$@" >/dev/null
    elif command -v dnf >/dev/null; then dnf install -y -q "$@" >/dev/null
    elif command -v yum >/dev/null; then yum install -y -q "$@" >/dev/null
    elif command -v apk >/dev/null; then apk add --no-cache -q "$@" >/dev/null
    else die "no supported package manager to install: $*"; fi
}

choose_panel() {
    [[ -n "$PANEL" ]] && return
    echo "Panel type:"
    echo "  1) XiaoBoard (wyx2685/v2board, v2node API)"
    echo "  2) Xboard (cedar2025)"
    echo "  3) V2Board (vmess / trojan / shadowsocks)"
    local c; ask c "Choice" 1
    case "$c" in 1) PANEL=xiaoboard ;; 2) PANEL=xboard ;; 3) PANEL=v2board ;; *) die "invalid choice" ;; esac
}

PANEL="${PANEL,,}"
if [[ $UPDATE_ONLY -eq 1 ]]; then
    [[ -f "$CONF" ]] || die "v2node-rs is not installed ($CONF not found)"
    PANEL=skip
elif [[ -z "$API_HOST" || -z "$NODE_ID" || -z "$API_KEY" ]]; then
    choose_panel
fi
PANEL="${PANEL:-xiaoboard}"
case "$PANEL" in
    skip) ;;
    xiaoboard|v2node|wyx2685) PANEL=xiaoboard ;;
    xboard|v2board) ;;
    *) die "--panel must be xiaoboard, xboard or v2board" ;;
esac

if [[ $UPDATE_ONLY -eq 0 ]]; then
[[ -n "$API_HOST" ]] || ask API_HOST "Panel API URL (e.g. https://panel.example.com)"
[[ -n "$NODE_ID" ]] || ask NODE_ID "Node ID"
[[ -n "$API_KEY" ]] || ask API_KEY "Server token"
if [[ "$PANEL" == v2board && -z "$NODE_TYPE" ]]; then
    ask NODE_TYPE "Node type (vmess | trojan | shadowsocks)" vmess
fi
[[ "$API_HOST" =~ ^https?:// ]] || die "the panel URL must start with http:// or https://"
[[ "$NODE_ID" =~ ^[0-9]+$ ]] || die "the node ID must be a number"
[[ -n "$API_KEY" ]] || die "the server token is required"
fi

if [[ -z "$MODE" ]]; then
    if [[ -f "$CONF_DIR/mode" ]]; then MODE="$(cat "$CONF_DIR/mode")"
    elif [[ $YES -eq 1 ]]; then MODE=docker
    else
        echo "Run mode:"
        echo "  1) Docker (recommended)"
        echo "  2) systemd (native binary)"
        local_c=""; ask local_c "Choice" 1
        [[ "$local_c" == 2 ]] && MODE=systemd || MODE=docker
    fi
fi
[[ "$MODE" == docker || "$MODE" == systemd ]] || die "--mode must be docker or systemd"

command -v curl >/dev/null || pkg_install curl
command -v tar >/dev/null || pkg_install tar

if [[ -z "$VERSION" && -n "${TUNNIX_LOCAL_TARBALL:-}" ]]; then
    VERSION="v0.0.0-local"
fi
if [[ -z "$VERSION" ]]; then
    VERSION="$(curl -fsSL "https://api.github.com/repos/$REPO/releases/latest" | sed -n 's/.*"tag_name": *"\([^"]*\)".*/\1/p' | head -n1)"
    [[ -n "$VERSION" ]] || die "could not determine the latest release from GitHub"
fi
[[ "$VERSION" == v* ]] || VERSION="v$VERSION"
green "TunnixNode $VERSION | panel: ${PANEL/skip/unchanged} | mode: $MODE | $ARCH"

mkdir -p "$CONF_DIR" "$DATA_DIR"
chmod 700 "$CONF_DIR"
if [[ $CERT_DIR_EXPLICIT -eq 1 ]]; then
    if [[ -n "$CERT_DIR" ]]; then
        [[ -d "$CERT_DIR" ]] || die "--cert-dir directory not found: $CERT_DIR"
        CERT_DIR="$(cd -- "$CERT_DIR" && pwd -L)"
        while [[ "$CERT_DIR" != "/" && "$CERT_DIR" == */ ]]; do CERT_DIR="${CERT_DIR%/}"; done
        [[ "$CERT_DIR" != "/" ]] || die "--cert-dir cannot be /"
        [[ "$CERT_DIR" != *:* && "$CERT_DIR" != *\"* && "$CERT_DIR" != *$'\n'* ]] || die "--cert-dir contains unsupported characters: $CERT_DIR"
        printf '%s\n' "$CERT_DIR" > "$CONF_DIR/cert_dir"
    else
        rm -f "$CONF_DIR/cert_dir"
    fi
else
    if [[ -f "$CONF_DIR/cert_dir" ]]; then
        CERT_DIR="$(tr -d '\r' < "$CONF_DIR/cert_dir" 2>/dev/null | sed -n '/[^[:space:]]/{s/^[[:space:]]*//;s/[[:space:]]*$//;p;q;}')"
    elif [[ -f "$COMPOSE_DIR/docker-compose.yml" ]]; then
        # Migrate legacy docker-compose.yml custom :ro bind mounts created before $CONF_DIR/cert_dir existed.
        while IFS= read -r vol_line; do
            vol_line="${vol_line//$'\r'/}"
            vol_line="${vol_line#"${vol_line%%[![:space:]]*}"}"
            [[ "$vol_line" == -\ * ]] || continue
            vol_spec="${vol_line#- }"
            vol_spec="${vol_spec#\"}"
            vol_spec="${vol_spec%\"}"
            vol_spec="${vol_spec#\'}"
            vol_spec="${vol_spec%\'}"
            [[ "$vol_spec" == *:ro ]] || continue
            vol_body="${vol_spec%:ro}"
            vol_src="${vol_body%%:*}"
            vol_dst="${vol_body#*:}"
            if [[ -n "$vol_src" && "$vol_src" == "$vol_dst" && "$vol_src" == /* && "$vol_src" != "/" \
                && "$vol_src" != "$CONF_DIR" && "$vol_src" != "$DATA_DIR" && "$vol_src" != "/etc/v2node" ]]; then
                CERT_DIR="$vol_src"
                printf '%s\n' "$CERT_DIR" > "$CONF_DIR/cert_dir"
                break
            fi
        done < "$COMPOSE_DIR/docker-compose.yml"
    fi
    while [[ "$CERT_DIR" != "/" && "$CERT_DIR" == */ ]]; do CERT_DIR="${CERT_DIR%/}"; done
    if [[ -n "$CERT_DIR" ]]; then
        if [[ "$CERT_DIR" != /* || "$CERT_DIR" == "/" || "$CERT_DIR" == *:* || "$CERT_DIR" == *\"* || "$CERT_DIR" == *$'\n'* ]]; then
            yellow "Warning: saved --cert-dir is invalid ($CERT_DIR); skipping mount"
            CERT_DIR=""
        elif [[ ! -d "$CERT_DIR" ]]; then
            yellow "Warning: saved --cert-dir not found: $CERT_DIR; skipping mount"
            CERT_DIR=""
        fi
    fi
fi
if [[ $REPLACE -eq 1 && -f "$CONF" ]]; then
    cp "$CONF" "$CONF.bak.$(date +%s)"
    rm -f "$CONF"
fi

# ---------- download / install ----------
install_docker() {
    if ! command -v docker >/dev/null; then
        yellow "Installing Docker..."
        curl -fsSL https://get.docker.com | sh
    fi
    systemctl enable --now docker >/dev/null 2>&1 || true
    docker compose version >/dev/null 2>&1 || pkg_install docker-compose-plugin
}

run_node_cli() { # runs a tunnix-node subcommand (add-node, x25519, ...)
    if [[ "$MODE" == docker ]]; then
        local -a vol_args=(-v "$CONF_DIR:$CONF_DIR" -v "$DATA_DIR:$DATA_DIR")
        if [[ -d /etc/v2node ]]; then
            vol_args+=(-v "/etc/v2node:/etc/v2node:ro")
        fi
        if [[ -n "$CERT_DIR" && -d "$CERT_DIR" && "$CERT_DIR" != "$CONF_DIR" && "$CERT_DIR" != "$DATA_DIR" && "$CERT_DIR" != "/etc/v2node" ]]; then
            vol_args+=(-v "$CERT_DIR:$CERT_DIR:ro")
        fi
        docker run --rm "${vol_args[@]}" "$IMAGE:${VERSION#v}" "$@"
    else
        "$BIN_DIR/tunnix-node" "$@"
    fi
}

if [[ "$MODE" == docker ]]; then
    install_docker
    [[ -n "${TUNNIX_LOCAL_IMAGE:-}" ]] || docker pull "$IMAGE:${VERSION#v}"
    mkdir -p "$COMPOSE_DIR"
    extra_volumes=""
    if [[ -d /etc/v2node ]]; then
        extra_volumes="${extra_volumes}      - /etc/v2node:/etc/v2node:ro
"
    fi
    if [[ -n "$CERT_DIR" && -d "$CERT_DIR" ]]; then
        if [[ "$CERT_DIR" != "$CONF_DIR" && "$CERT_DIR" != "$DATA_DIR" && "$CERT_DIR" != "/etc/v2node" ]]; then
            extra_volumes="${extra_volumes}      - \"${CERT_DIR}:${CERT_DIR}:ro\"
"
        fi
    fi
    cat > "$COMPOSE_DIR/docker-compose.yml" <<EOF
services:
  tunnix-node:
    image: $IMAGE:${VERSION#v}
    container_name: $NAME
    restart: always
    stop_grace_period: 20s
    network_mode: host
    command: ["server", "-c", "$CONF"]
    cap_add:
      - NET_ADMIN
    volumes:
      - $CONF_DIR:$CONF_DIR
      - $DATA_DIR:$DATA_DIR
${extra_volumes}    ulimits:
      nofile:
        soft: 1048576
        hard: 1048576
    logging:
      driver: json-file
      options:
        max-size: "20m"
        max-file: "3"
EOF
    # Remove a previous systemd install, if any.
    systemctl disable --now "$NAME" >/dev/null 2>&1 || true
else
    tmp="$(mktemp -d)"
    trap 'rm -rf "$tmp"' EXIT
    archive_name="tunnix-node-linux-$ARCH.tar.gz"
    url="https://github.com/$REPO/releases/download/$VERSION/$archive_name"
    expected_sha=""
    if [[ -n "${TUNNIX_LOCAL_TARBALL:-}" ]]; then
        # Testing: install from a local build instead of GitHub (fail-closed SHA256 required).
        [[ -f "$TUNNIX_LOCAL_TARBALL" ]] || die "local tarball not found: $TUNNIX_LOCAL_TARBALL"
        cp "$TUNNIX_LOCAL_TARBALL" "$tmp/tn.tar.gz"
        if [[ -n "${TUNNIX_TARBALL_SHA256:-}" ]]; then
            expected_sha="$(normalize_sha256_hex "$TUNNIX_TARBALL_SHA256")"
        elif [[ -f "${TUNNIX_LOCAL_TARBALL}.sha256" ]]; then
            expected_sha="$(parse_sha256_file "${TUNNIX_LOCAL_TARBALL}.sha256" "$(basename -- "$TUNNIX_LOCAL_TARBALL")")"
        else
            die "TUNNIX_LOCAL_TARBALL requires TUNNIX_TARBALL_SHA256 or ${TUNNIX_LOCAL_TARBALL}.sha256"
        fi
    else
        yellow "Downloading $url"
        curl -fL --retry 3 -o "$tmp/tn.tar.gz" "$url" || die "download failed"
        curl -fsSL -o "$tmp/tn.tar.gz.sha256" "$url.sha256" || die "failed to download SHA256 checksum ($url.sha256)"
        expected_sha="$(parse_sha256_file "$tmp/tn.tar.gz.sha256" "$archive_name")"
    fi
    actual_sha="$(compute_sha256 "$tmp/tn.tar.gz")"
    [[ "$actual_sha" == "$expected_sha" ]] || die "SHA256 checksum mismatch (expected $expected_sha, got $actual_sha)"
    tar -xzf "$tmp/tn.tar.gz" -C "$tmp" || die "failed to extract tarball"
    [[ -f "$tmp/tunnix-node" ]] || die "archive missing tunnix-node binary"
    install -d "$BIN_DIR"
    install -m 755 "$tmp/tunnix-node" "$BIN_DIR/tunnix-node"
    for geodat in geoip.dat geosite.dat; do
        if [[ -f "$tmp/$geodat" ]]; then
            install -m 644 "$tmp/$geodat" "$DATA_DIR/$geodat"
        elif [[ -z "${TUNNIX_LOCAL_TARBALL:-}" && "${TUNNIX_SKIP_GEO:-0}" != "1" && ! -f "$DATA_DIR/$geodat" && ! -f "/usr/local/share/xray/$geodat" ]]; then
            geo_url="https://github.com/Loyalsoldier/v2ray-rules-dat/releases/latest/download/$geodat"
            if curl -fsSL --retry 2 -o "$tmp/$geodat" "$geo_url" 2>/dev/null \
                && curl -fsSL --retry 2 -o "$tmp/$geodat.sha256sum" "$geo_url.sha256sum" 2>/dev/null; then
                geo_exp="$(parse_sha256_file "$tmp/$geodat.sha256sum" "$geodat" 2>/dev/null || true)"
                geo_act="$(compute_sha256 "$tmp/$geodat" 2>/dev/null || true)"
                if [[ -n "$geo_exp" && "$geo_exp" == "$geo_act" ]]; then
                    install -m 644 "$tmp/$geodat" "$DATA_DIR/$geodat"
                else
                    yellow "Warning: checksum mismatch downloading $geodat; skipped"
                fi
            else
                yellow "Warning: could not download $geodat; install manually to $DATA_DIR/$geodat if using geo rules"
            fi
        fi
    done
    cat > "/etc/systemd/system/$NAME.service" <<EOF
[Unit]
Description=TunnixNode
After=network-online.target nss-lookup.target
Wants=network-online.target

[Service]
Type=simple
User=root
ExecStart=$BIN_DIR/tunnix-node server -c $CONF
Restart=always
RestartSec=5
LimitNOFILE=1048576
KillSignal=SIGTERM
TimeoutStopSec=20

[Install]
WantedBy=multi-user.target
EOF
    systemctl daemon-reload
    if [[ -f "$COMPOSE_DIR/docker-compose.yml" ]] && command -v docker >/dev/null; then
        docker compose -f "$COMPOSE_DIR/docker-compose.yml" down >/dev/null 2>&1 || true
    fi
fi

if [[ $UPDATE_ONLY -eq 0 ]]; then
add_args=(add-node -c "$CONF" --panel "$PANEL" --api-host "$API_HOST" --node-id "$NODE_ID" --api-key "$API_KEY")
[[ -n "$NODE_TYPE" ]] && add_args+=(--node-type "$NODE_TYPE")
run_node_cli "${add_args[@]}"
fi
echo "$MODE" > "$CONF_DIR/mode"
echo "$VERSION" > "$CONF_DIR/version"

if [[ $BBR -eq 1 ]]; then
    grep -q 'net.core.default_qdisc' /etc/sysctl.conf || echo 'net.core.default_qdisc=fq' >> /etc/sysctl.conf
    grep -q 'net.ipv4.tcp_congestion_control' /etc/sysctl.conf || echo 'net.ipv4.tcp_congestion_control=bbr' >> /etc/sysctl.conf
    sysctl -p >/dev/null 2>&1 || true
    green "BBR enabled"
fi

# ---------- management command ----------
cat > "$MANAGER" <<'MANAGER_EOF'
#!/usr/bin/env bash
# tunnix - TunnixNode management
NAME=tunnix-node
CONF_DIR=/etc/tunnix-node
CONF=$CONF_DIR/config.json
DATA_DIR=/var/lib/tunnix-node
COMPOSE=/opt/tunnix-node/docker-compose.yml
BIN=/usr/local/tunnix-node/tunnix-node
REPO_FILE=$CONF_DIR/repo
CERT_DIR_FILE=$CONF_DIR/cert_dir
MODE=$(cat $CONF_DIR/mode 2>/dev/null || echo docker)
REPO=$(cat $REPO_FILE 2>/dev/null)

cli() {
    if [[ $MODE == docker ]]; then
        local image; image=$(sed -n 's/^ *image: *//p' "$COMPOSE" | head -n1)
        local -a vol_args=(-v "$CONF_DIR:$CONF_DIR" -v "$DATA_DIR:$DATA_DIR")
        if [[ -d /etc/v2node ]]; then
            vol_args+=(-v "/etc/v2node:/etc/v2node:ro")
        fi
        local cert_dir=""
        if [[ -f "$CERT_DIR_FILE" ]]; then
            cert_dir="$(tr -d '\r' < "$CERT_DIR_FILE" 2>/dev/null | sed -n '/[^[:space:]]/{s/^[[:space:]]*//;s/[[:space:]]*$//;p;q;}')"
            while [[ "$cert_dir" != "/" && "$cert_dir" == */ ]]; do cert_dir="${cert_dir%/}"; done
        fi
        if [[ -n "$cert_dir" && "$cert_dir" == /* && "$cert_dir" != "/" && "$cert_dir" != *:* && "$cert_dir" != *\"* \
            && -d "$cert_dir" && "$cert_dir" != "$CONF_DIR" && "$cert_dir" != "$DATA_DIR" && "$cert_dir" != "/etc/v2node" ]]; then
            vol_args+=(-v "$cert_dir:$cert_dir:ro")
        fi
        docker run --rm "${vol_args[@]}" "$image" "$@"
    else "$BIN" "$@"; fi
}
svc() {
    if [[ $MODE == docker ]]; then
        case $1 in
            start) docker compose -f $COMPOSE up -d ;;
            stop) docker compose -f $COMPOSE stop ;;
            restart) docker compose -f $COMPOSE up -d --force-recreate ;;
            status) docker ps -a --filter name=^/$NAME$ --format 'table {{.Names}}\t{{.Status}}\t{{.Image}}' ;;
            log) docker logs -f --tail 200 $NAME ;;
        esac
    else
        case $1 in
            log) journalctl -u $NAME -e --no-pager -f ;;
            *) systemctl $1 $NAME ;;
        esac
    fi
}
usage() {
cat <<EOF
Usage: tunnix <command>
  start | stop | restart | status | log      control the service
  add   --panel P --api-host URL --node-id N --api-key K [--node-type T]
                                             add a node
  remove --api-host URL --node-id N          remove a node
  config                                     edit the configuration
  update [vX.Y.Z]                            update to a release
  x25519                                     generate a REALITY key pair
  version                                    show the version
  uninstall                                  remove TunnixNode
EOF
}

case "${1:-}" in
    start|stop|restart|status|log) svc "$1" ;;
    add) shift; cli add-node -c $CONF "$@" && svc restart ;;
    remove) shift; cli remove-node -c $CONF "$@" && svc restart ;;
    config) ${EDITOR:-vi} $CONF && cli check -c $CONF && svc restart ;;
    update) shift; V=${1:-}; [[ -n $V ]] && V="--version $V"
        TUNNIX_REPO=$REPO bash <(curl -fsSL "https://raw.githubusercontent.com/$REPO/main/scripts/install.sh") --mode $MODE $V --update-only ;;
    x25519) cli x25519 ;;
    version) cli version ;;
    uninstall)
        read -r -p "Remove TunnixNode and its configuration? [y/N] " a; [[ $a == y || $a == Y ]] || exit 0
        if [[ $MODE == docker ]]; then docker compose -f $COMPOSE down; rm -rf /opt/tunnix-node
        else systemctl disable --now $NAME; rm -f /etc/systemd/system/$NAME.service; systemctl daemon-reload; rm -rf /usr/local/tunnix-node; fi
        rm -rf $CONF_DIR /var/lib/tunnix-node /usr/bin/tunnix; echo "Removed." ;;
    *) usage ;;
esac
MANAGER_EOF
chmod +x "$MANAGER"
echo "$REPO" > "$CONF_DIR/repo"

# ---------- start ----------
if [[ "$MODE" == docker ]]; then
    docker compose -f "$COMPOSE_DIR/docker-compose.yml" up -d --force-recreate
else
    systemctl enable "$NAME" >/dev/null 2>&1
    systemctl restart "$NAME"
fi
sleep 3
green "v2node-rs $VERSION installed."
echo "Manage with: tunnix status | tunnix log | tunnix add ... | tunnix update"
"$MANAGER" status || true
