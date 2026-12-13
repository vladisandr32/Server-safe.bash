#!/usr/bin/env bash
# =============================================================================
# server-safe v3.0 — защита и обслуживание Debian/Ubuntu-сервера (в т.ч. VPS)
#
#   sudo bash server-safe.sh                 # мастер настройки (интерактивно)
#   sudo bash server-safe.sh -y [опции]      # без вопросов
#   sudo bash server-safe.sh --dry-run       # показать, что изменится (diff), ничего не трогая
#   sudo server-safe audit                   # аудит: что уже настроено, что нет
#   sudo server-safe --help                  # все команды и опции
#
# Принципы: идемпотентность (повторный запуск безопасен), всё, что уже
# настроено, определяется и пропускается; перед правкой файлов делается бэкап;
# изменения SSH откатываются автоматически, если вход не подтверждён.
# =============================================================================
set -Eeuo pipefail
export LC_ALL=C.UTF-8   # корректная ширина колонок с кириллицей
shopt -s lastpipe   # последний элемент конвейера выполняется в текущей оболочке (нужно для put_file и CHANGED)
trap 'printf "Ошибка на строке %s: %s\n" "$LINENO" "$BASH_COMMAND" >&2' ERR

PROG_VERSION="3.0"
INSTALL_PATH="/usr/local/sbin/server-safe"
CONF_DIR="/etc/server-safe"
CONF_FILE="$CONF_DIR/server-safe.conf"
TG_ENV="$CONF_DIR/telegram.env"
TG_NOTIFY="/usr/local/sbin/ssh-login-notify"
STATE_DIR="/var/lib/server-safe"
PENDING="$STATE_DIR/ssh-pending"
MANAGED_LIST="$STATE_DIR/managed.list"
BACKUP_ROOT="/var/backups/server-safe"
BACKUP_DIR="$BACKUP_ROOT/$(date +%Y%m%d-%H%M%S)"
LOG_FILE="/var/log/server-safe.log"
LOCK_FILE="/run/server-safe.lock"
SSH_CONF="/etc/ssh/sshd_config.d/00-server-safe.conf"
F2B_CONF="/etc/fail2ban/jail.d/server-safe.local"
F2B_RECIDIVE="/etc/fail2ban/jail.d/server-safe-recidive.local"
SYSCTL_CONF="/etc/sysctl.d/99-server-safe.conf"
JOURNAL_CONF="/etc/systemd/journald.conf.d/server-safe.conf"
SCRIPT_PATH=$(readlink -f "${BASH_SOURCE[0]}" 2>/dev/null || echo "$0")
SCRIPT_DIR=$(dirname "$SCRIPT_PATH")

# shellcheck disable=SC2034  # переменные OPTVARS используются через косвенную подстановку (yes_, ask)
# ---------- оформление и логирование ----------
if [[ -t 1 ]]; then
    C_RED=$'\033[0;31m'; C_GREEN=$'\033[0;32m'; C_YELLOW=$'\033[1;33m'
    C_BLUE=$'\033[0;34m'; C_BOLD=$'\033[1m'; C_DIM=$'\033[2m'; C_NC=$'\033[0m'
else
    C_RED=""; C_GREEN=""; C_YELLOW=""; C_BLUE=""; C_BOLD=""; C_DIM=""; C_NC=""
fi
DRY=0
INTERACTIVE=1
[[ -t 0 && -t 1 ]] || INTERACTIVE=0
ISSUES=()
FINDINGS=()
NOTIFY=0
QUIET=0
TMP_FILES=()
CHANGED=0
N_BAD=0
N_WARN=0

_log() {
    if ((DRY)); then return 0; fi
    printf '%s %s\n' "$(date '+%F %T')" "$*" >> "$LOG_FILE" 2>/dev/null || true
}
info() { printf '%s\n' "${C_BLUE}ℹ${C_NC}  $*"; _log "INFO  $*"; }
ok()   { printf '%s\n' "${C_GREEN}✔${C_NC}  $*"; _log "OK    $*"; }
warn() { printf '%s\n' "${C_YELLOW}⚠${C_NC}  $*" >&2; _log "WARN  $*"; }
skip() { printf '%s\n' "${C_DIM}↷  $* — уже настроено${C_NC}"; _log "SKIP  $*"; }
die()  { printf '%s\n' "${C_RED}✖${C_NC}  $*" >&2; _log "FATAL $*"; exit 1; }
note() { ISSUES+=("$*"); }
STEP_N=0
step() { STEP_N=$((STEP_N + 1)); printf '\n%s\n' "${C_BOLD}━━ [${STEP_N}] $*${C_NC}"; _log "STEP  $*"; }
cleanup() { if ((${#TMP_FILES[@]})); then rm -f "${TMP_FILES[@]}"; fi; return 0; }
trap cleanup EXIT

run() {
    if ((DRY)); then printf '%s\n' "${C_DIM}   [dry-run] $*${C_NC}"; else "$@"; fi
}
runq() {   # как run, но stdout подавлен (ошибки видны)
    if ((DRY)); then printf '%s\n' "${C_DIM}   [dry-run] $*${C_NC}"; else "$@" >/dev/null; fi
}
yes_() { [[ ${!1:-} == yes ]]; }

# ---------- параметры ----------
OPTVARS=(NEW_USER SSH_PORT ALLOW_PORTS OPEN_LISTENING FORWARDING SUDO_NOPASSWD ROOT_LOGIN
    RESTRICT_USERS PUBKEY PUBKEY_FILE GITHUB_USER BAN_TIME SSH_BAN_TIME SSH_MAX_RETRY FIND_TIME
    IGNORE_IPS IGNORE_SELF FIREWALL FAIL2BAN HARDEN_SYSCTL AUTO_UPDATES AUTO_REBOOT UPGRADE
    SWAP TIMEZONE NEW_HOSTNAME JOURNAL_LIMIT TELEGRAM TG_TOKEN TG_CHAT_ID TG_SOCKS CONFIRM_TIMEOUT CHECK_SCHEDULE)
NOSAVE=" PUBKEY PUBKEY_FILE TG_TOKEN TG_CHAT_ID TG_SOCKS UPGRADE CONFIRM_TIMEOUT OPEN_LISTENING "
for v in "${OPTVARS[@]}"; do unset "$v"; done   # чтобы случайные переменные окружения не влияли

declare -A DEF=()
load_conf() {   # безопасный разбор KEY=VALUE (без выполнения кода)
    local f=$1 line k v
    [[ -r $f ]] || return 0
    while IFS= read -r line || [[ -n $line ]]; do
        [[ $line =~ ^[[:space:]]*([A-Z_]+)=(.*)$ ]] || continue
        k=${BASH_REMATCH[1]}; v=${BASH_REMATCH[2]}
        v=${v%\"}; v=${v#\"}; v=${v%\'}; v=${v#\'}
        DEF[$k]=$v
    done < "$f"
}
for v in "${OPTVARS[@]}"; do     # переменные окружения с префиксом SS_ (SS_NEW_USER, SS_SSH_PORT, ...)
    sv="SS_$v"
    if [[ -n ${!sv+x} ]]; then printf -v "$v" '%s' "${!sv}"; fi
done

usage() {
    cat <<EOF
server-safe v${PROG_VERSION} — защита и обслуживание Debian/Ubuntu-сервера (в т.ч. VPS)

Команды (sudo server-safe КОМАНДА):
  setup (по умолчанию)   мастер настройки; безопасно запускать повторно
  audit | status         аудит: что настроено, что нет, что торчит наружу
  add-key                добавить SSH-ключ:  --user U  (--github-user L | --pubkey K | --pubkey-file F)
  allow PORT[/tcp|udp]   открыть порт в ufw (запоминается в конфиге)
  deny  PORT[/tcp|udp]   закрыть порт
  unban IP               снять бан fail2ban
  tg-test                тест Telegram-уведомления
  check [--notify]       тихий аудит; с --notify шлёт в Telegram, только если набор проблем изменился
  schedule on [daily|weekly|HH:MM] | off | status   периодическая проверка (systemd-таймер)
  confirm                подтвердить изменения SSH (если ждут подтверждения)
  rollback-ssh           откатить последние изменения SSH
  uninstall              убрать всё, что настроил server-safe (из бэкапов)
  self-install           скопировать скрипт в ${INSTALL_PATH}
  version

Опции setup:
  -y, --yes              без вопросов (берутся значения по умолчанию/сохранённые)
  -n, --dry-run          ничего не менять, показать diff
  --user NAME            новый пользователь с sudo
  --port N               SSH-порт (по умолчанию — оставить текущий)
  --root-login MODE      no (по умолчанию) | prohibit-password
  --restrict-users       AllowUsers только для --user
  --sudo-nopasswd        sudo без пароля
  --pubkey "KEY" | --pubkey-file F | --github-user LOGIN   источники SSH-ключей
  --allow-ports LIST     напр. "443/tcp,443/udp,80/tcp" ("-" = ничего)
  --open-listening / --strict-firewall   открывать ли порты уже работающих сервисов (yes/no)
  --firewall MODE        auto (по умолчанию) | ufw | none
  --forwarding | --no-forwarding         IP forwarding (v4/v6)
  --fail2ban MODE        auto | yes | no          (--no-fail2ban)
  --ban-time T  --ssh-ban-time T  --max-retry N  --find-time T  --ignore-ip "IP ..."
  --no-ignore-self       не вносить мой текущий IP в белый список fail2ban
  --no-harden-sysctl     не применять сетевой/ядерный sysctl-харденинг
  --auto-updates | --no-auto-updates   автообновления безопасности
  --auto-reboot HH:MM    авто-перезагрузка после обновлений ядра
  --upgrade | --no-upgrade             apt upgrade (по умолчанию: да на первом запуске)
  --swap SIZE|auto       создать swap-файл (напр. 1G)
  --timezone TZ  --hostname NAME  --journal-limit SIZE (по умолчанию 200M)
  --tg-token T --tg-chat ID [--tg-socks HOST:PORT] | --no-telegram
  --check-schedule S     периодическая проверка с алертами: off | daily | weekly | HH:MM (--no-check)
  --confirm-timeout MIN  авто-откат SSH, если вход не подтверждён (интерактивно 10, иначе 0=выкл)
  --defaults FILE        файл со значениями по умолчанию (KEY=VALUE)

Приоритет значений: опции > переменные SS_<ИМЯ> > сохранённый конфиг >
defaults-файлы (./server-safe.defaults, /etc/server-safe/defaults.conf) > встроенные.
EOF
}

ARGS=()
# shellcheck disable=SC2034
parse_opts() {
    while (($#)); do
        case "$1" in
            -y|--yes)            INTERACTIVE=0; shift ;;
            -n|--dry-run)        DRY=1; shift ;;
            --user)              NEW_USER=${2:?}; shift 2 ;;
            --port)              SSH_PORT=${2:?}; shift 2 ;;
            --root-login)        ROOT_LOGIN=${2:?}; shift 2 ;;
            --restrict-users)    RESTRICT_USERS=yes; shift ;;
            --sudo-nopasswd)     SUDO_NOPASSWD=yes; shift ;;
            --pubkey)            PUBKEY=${2:?}; shift 2 ;;
            --pubkey-file)       PUBKEY_FILE=${2:?}; shift 2 ;;
            --github-user)       GITHUB_USER=${2:?}; shift 2 ;;
            --allow-ports)       ALLOW_PORTS=${2-}; shift 2 ;;
            --open-listening)    OPEN_LISTENING=yes; shift ;;
            --strict-firewall)   OPEN_LISTENING=no; shift ;;
            --firewall)          FIREWALL=${2:?}; shift 2 ;;
            --forwarding)        FORWARDING=yes; shift ;;
            --no-forwarding)     FORWARDING=no; shift ;;
            --fail2ban)          FAIL2BAN=${2:?}; shift 2 ;;
            --no-fail2ban)       FAIL2BAN=no; shift ;;
            --ban-time)          BAN_TIME=${2:?}; shift 2 ;;
            --ssh-ban-time)      SSH_BAN_TIME=${2:?}; shift 2 ;;
            --max-retry)         SSH_MAX_RETRY=${2:?}; shift 2 ;;
            --find-time)         FIND_TIME=${2:?}; shift 2 ;;
            --ignore-ip)         IGNORE_IPS=${2-}; shift 2 ;;
            --no-ignore-self)    IGNORE_SELF=no; shift ;;
            --no-harden-sysctl)  HARDEN_SYSCTL=no; shift ;;
            --auto-updates)      AUTO_UPDATES=yes; shift ;;
            --no-auto-updates)   AUTO_UPDATES=no; shift ;;
            --auto-reboot)       AUTO_REBOOT=${2:?}; shift 2 ;;
            --upgrade)           UPGRADE=yes; shift ;;
            --no-upgrade)        UPGRADE=no; shift ;;
            --swap)              SWAP=${2:?}; shift 2 ;;
            --timezone)          TIMEZONE=${2:?}; shift 2 ;;
            --hostname)          NEW_HOSTNAME=${2:?}; shift 2 ;;
            --journal-limit)     JOURNAL_LIMIT=${2:?}; shift 2 ;;
            --tg-token)          TG_TOKEN=${2:?}; shift 2 ;;
            --tg-chat)           TG_CHAT_ID=${2:?}; shift 2 ;;
            --tg-socks)          TG_SOCKS=${2-}; shift 2 ;;
            --no-telegram)       TELEGRAM=no; shift ;;
            --confirm-timeout)   CONFIRM_TIMEOUT=${2:?}; shift 2 ;;
            --check-schedule)    CHECK_SCHEDULE=${2:?}; shift 2 ;;
            --no-check)          CHECK_SCHEDULE=off; shift ;;
            --notify)            NOTIFY=1; shift ;;
            --quiet)             QUIET=1; shift ;;
            --defaults)          load_conf "${2:?}"; shift 2 ;;
            -h|--help)           usage; exit 0 ;;
            --)                  shift; ARGS+=("$@"); break ;;
            -*)                  die "Неизвестная опция: $1 (см. --help)" ;;
            *)                   ARGS+=("$1"); shift ;;
        esac
    done
}

# ask VAR "Вопрос" "по умолчанию": спрашивает, только если VAR не задана флагом/окружением
ask() {
    local var=$1 prompt=$2 def=$3 val
    if [[ -n ${DEF[$var]+x} ]]; then def=${DEF[$var]}; fi
    if [[ -z ${!var+x} ]]; then
        if ((INTERACTIVE)); then
            read -rp "$prompt [${def:-пусто}]: " val || val=""
            val=${val:-$def}
            if [[ $val == "-" ]]; then val=""; fi
        else
            val=$def
        fi
        printf -v "$var" '%s' "$val"
    fi
}
norm_bool() {
    local v=${!1,,}
    case $v in y|yes|true|1) printf -v "$1" '%s' yes ;; *) printf -v "$1" '%s' no ;; esac
}

# ---------- файлы: бэкап, идемпотентная запись, diff ----------
backup_file() {
    local f=$1 dest
    if [[ ! -e $f ]]; then return 0; fi
    dest="$BACKUP_DIR$f"
    mkdir -p "$(dirname "$dest")"
    cp -a "$f" "$dest"
}
record_managed() {
    mkdir -p "$STATE_DIR"
    if ! grep -qxF "$1" "$MANAGED_LIST" 2>/dev/null; then printf '%s\n' "$1" >> "$MANAGED_LIST"; fi
}
# put_file PATH MODE [OWNER:GROUP] < содержимое. Пишет только если изменилось; CHANGED=1/0
put_file() {
    local path=$1 mode=$2 owner=${3:-root:root} tmp
    tmp=$(mktemp); TMP_FILES+=("$tmp")
    cat > "$tmp"
    CHANGED=0
    if [[ -f $path ]] && cmp -s "$tmp" "$path" && [[ $(stat -c %a "$path") == "$mode" ]]; then
        return 0
    fi
    CHANGED=1
    if ((DRY)); then
        info "[dry-run] будет изменён: $path"
        if [[ -f $path ]]; then diff -u "$path" "$tmp" | sed 's/^/     /' || true
        else sed 's/^/     + /' "$tmp"; fi
        return 0
    fi
    backup_file "$path"
    install -D -m "$mode" -o "${owner%%:*}" -g "${owner##*:}" "$tmp" "$path"
    record_managed "$path"
}

# ---------- определение окружения ----------
OS_ID=""; OS_PRETTY="?"; VIRT="none"; IS_CONTAINER=0
detect_env() {
    if [[ -r /etc/os-release ]]; then
        local like
        # shellcheck disable=SC1091
        OS_ID=$( . /etc/os-release; printf '%s' "${ID:-}" )
        # shellcheck disable=SC1091
        OS_PRETTY=$( . /etc/os-release; printf '%s' "${PRETTY_NAME:-}" )
        # shellcheck disable=SC1091
        like=$( . /etc/os-release; printf '%s' "${ID_LIKE:-}" )
        if [[ $OS_ID != debian && $OS_ID != ubuntu && $like != *debian* ]]; then
            warn "Система не Debian/Ubuntu (${OS_ID}) — скрипт не тестировался на ней"
        fi
    fi
    VIRT=$(systemd-detect-virt 2>/dev/null || true); VIRT=${VIRT:-none}
    if systemd-detect-virt -cq 2>/dev/null; then IS_CONTAINER=1; fi
}
server_ip() {
    local ip
    ip=$(ip -4 route get 1.1.1.1 2>/dev/null | awk '{for(i=1;i<=NF;i++) if($i=="src"){print $(i+1); exit}}' || true)
    if [[ -z $ip ]]; then ip=$(hostname -I 2>/dev/null | awk '{print $1}' || true); fi
    printf '%s' "${ip:-IP_СЕРВЕРА}"
}
self_ip() {   # IP, с которого мы сейчас зашли по SSH (для белого списка fail2ban)
    local ip=""
    if [[ -n ${SSH_CONNECTION:-} ]]; then ip=${SSH_CONNECTION%% *}; fi
    if [[ -z $ip ]]; then ip=$(who -m 2>/dev/null | sed -n 's/.*(\(.*\)).*/\1/p' || true); fi
    if [[ $ip =~ ^[0-9a-fA-F:.]+$ ]]; then printf '%s' "$ip"; fi
}
pkg_installed() { dpkg-query -W -f='${Status}' "$1" 2>/dev/null | grep -q 'install ok installed'; }
svc_active()    { systemctl is-active --quiet "$1" 2>/dev/null; }
SSHD_T=""
refresh_sshd_t() {
    if command -v sshd >/dev/null 2>&1 && [[ ! -d /run/sshd ]]; then install -d -m 0755 /run/sshd; fi   # без него sshd -T не работает
    SSHD_T=$(sshd -T 2>/dev/null || true)
}
sysctl_get() { sysctl -n "$1" 2>/dev/null || echo "?"; }
sshd_eff()  { awk -v k="$1" '$1==k {print $2; exit}' <<<"$SSHD_T"; }
sshd_ports() { awk '$1=="port" {print $2}' <<<"$SSHD_T" | paste -sd, -; }
current_ssh_port() {
    local p; p=$(awk '$1=="port" && !s {print $2; s=1}' <<<"$SSHD_T")
    printf '%s' "${p:-22}"
}
ssh_unit()   { if systemctl cat ssh.service &>/dev/null; then echo ssh; else echo sshd; fi; }
sock_active() { systemctl is-enabled --quiet ssh.socket 2>/dev/null || systemctl is-active --quiet ssh.socket 2>/dev/null; }
port_listening() { ss -H -ltn "sport = :$1" 2>/dev/null | grep -q .; }
wait_port() { local i; for i in $(seq 1 20); do if port_listening "$1"; then return 0; fi; sleep 0.5; done; return 1; }
ufw_active() { command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -q '^Status: active'; }
listeners() {   # listeners tcp|udp -> "порт процесс" для слушающих НЕ на loopback
    ss -H -"${1:0:1}"lnp 2>/dev/null | awk '{
        a=$4; if (a ~ /^(127\.|\[::1\]|::1)/) next;
        n=split(a, p, ":"); port=p[n]; proc="";
        if (match($0, /users:\(\("[^"]+"/)) proc=substr($0, RSTART+9, RLENGTH-10);
        print port, proc }' | sort -k1,1n -u
}

# ---------- аудит ----------
row() {   # row ok|warn|bad|info "Метка" "Детали"
    local sym col
    if [[ $1 == warn || $1 == bad ]]; then FINDINGS+=("$1|$2|$3"); fi
    case $1 in
        ok)   sym="✔"; col=$C_GREEN ;;
        warn) sym="⚠"; col=$C_YELLOW; N_WARN=$((N_WARN + 1)) ;;
        bad)  sym="✖"; col=$C_RED;    N_BAD=$((N_BAD + 1)) ;;
        *)    sym="•"; col=$C_BLUE ;;
    esac
    local pad=$((26 - ${#2})); if ((pad < 1)); then pad=1; fi   # printf %-Ns считает байты, а не символы
    printf ' %s%s%s %s%*s %s\n' "$col" "$sym" "$C_NC" "$2" "$pad" "" "$3"
}
kv() { local pad=$((24 - ${#1})); if ((pad < 1)); then pad=1; fi; printf '  %s%*s %s\n' "$1" "$pad" "" "$2"; }
section() { printf '\n%s\n' "${C_BOLD}── $* ──${C_NC}"; }

cmd_audit() {
    refresh_sshd_t
    N_BAD=0; N_WARN=0
    local u=${NEW_USER:-${DEF[NEW_USER]:-}} v n files
    printf '%s\n' "${C_BOLD}server-safe v${PROG_VERSION} — аудит: $(hostname)${C_NC}"

    section "Система"
    row info "ОС" "$OS_PRETTY"
    row info "Ядро" "$(uname -r)"
    if ((IS_CONTAINER)); then row warn "Виртуализация" "$VIRT (контейнер: sysctl/BBR/swap могут быть недоступны)"
    else row info "Виртуализация" "$VIRT $(cat /sys/class/dmi/id/sys_vendor 2>/dev/null || true)"; fi
    row info "Локальный IP" "$(server_ip)"
    if [[ -f /run/reboot-required ]]; then row warn "Перезагрузка" "требуется (обновлено ядро/библиотеки)"; else row ok "Перезагрузка" "не требуется"; fi
    n=$(apt-get -s upgrade 2>/dev/null | grep -c '^Inst' || true)
    if ((n > 0)); then row warn "Обновления" "доступно пакетов: $n"; else row ok "Обновления" "всё актуально"; fi
    if [[ $(timedatectl show -p NTPSynchronized --value 2>/dev/null || true) == yes ]]; then row ok "Время (NTP)" "синхронизировано, $(timedatectl show -p Timezone --value 2>/dev/null)"
    else row warn "Время (NTP)" "не синхронизировано"; fi

    section "SSH"
    if [[ -z $SSHD_T ]]; then row bad "sshd" "не установлен или конфиг сломан (sshd -T)"
    else
        row info "Порт(ы)" "$(sshd_ports)"
        v=$(sshd_eff passwordauthentication); if [[ $v == no ]]; then row ok "Вход по паролю" "выключен"; else row bad "Вход по паролю" "ВКЛЮЧЁН (passwordauthentication $v)"; fi
        v=$(sshd_eff permitrootlogin)
        case $v in no) row ok "Вход root" "запрещён" ;; prohibit-password|without-password) row warn "Вход root" "только по ключу" ;; *) row bad "Вход root" "РАЗРЕШЁН ($v)" ;; esac
        v=$(sshd_eff pubkeyauthentication); if [[ $v == yes ]]; then row ok "Вход по ключу" "включён"; else row bad "Вход по ключу" "выключен"; fi
        v=$(sshd_eff allowusers); if [[ -n $v ]]; then row info "AllowUsers" "$(awk '$1=="allowusers"{$1="";print}' <<<"$SSHD_T")"; fi
        row info "maxauthtries" "$(sshd_eff maxauthtries)"
        if sock_active; then row info "Socket activation" "ssh.socket активен (смена порта требует daemon-reload)"; fi
        files=$(find /etc/ssh/sshd_config.d -maxdepth 1 -name '*.conf' -printf '%f\n' 2>/dev/null | sort | paste -sd' ' -)
        row info "Drop-in конфиги" "${files:-нет}"
        if [[ -f $SSH_CONF ]]; then row ok "Конфиг server-safe" "$SSH_CONF"; else row warn "Конфиг server-safe" "не применён"; fi
    fi
    if [[ -f $PENDING ]]; then row warn "Изменения SSH" "ждут подтверждения: server-safe confirm / rollback-ssh"; fi
    if [[ -n $u ]] && id "$u" &>/dev/null; then
        n=$(grep -cE '^(ssh|ecdsa|sk-)' "$(getent passwd "$u" | cut -d: -f6)/.ssh/authorized_keys" 2>/dev/null || true)
        row info "Ключей у $u" "${n:-0}"
        if id -nG "$u" | grep -qw sudo; then row ok "sudo у $u" "да"; else row warn "sudo у $u" "нет"; fi
    elif [[ -n $u ]]; then row warn "Пользователь $u" "не существует"; fi
    n=$(grep -cE '^(ssh|ecdsa|sk-)' /root/.ssh/authorized_keys 2>/dev/null || true)
    row info "Ключей у root" "${n:-0}"
    v=$(getent group sudo | cut -d: -f4); row info "Группа sudo" "${v:-пусто}"

    section "Firewall"
    if command -v ufw >/dev/null 2>&1; then
        if ufw_active; then
            row ok "ufw" "активен ($(ufw status verbose | awk -F': ' '/^Default/{print $2}' | head -1))"
            ufw status | awk 'NR>3 && NF' | head -12 | sed 's/^/        /'
        else row warn "ufw" "установлен, но не активен"; fi
    else row warn "ufw" "не установлен"; fi
    if svc_active firewalld; then row info "firewalld" "активен"; fi
    if command -v nft >/dev/null 2>&1 && [[ -n $(nft list tables 2>/dev/null) ]]; then row info "nftables" "есть таблицы: $(nft list tables 2>/dev/null | awk '{print $3}' | paste -sd' ' -)"; fi
    if svc_active docker; then row warn "Docker" "опубликованные порты обходят ufw! Биндь на 127.0.0.1 или используй ufw-docker"; fi
    row info "Слушают снаружи (tcp)" "$(listeners tcp | awk '{printf "%s%s ", $1, ($2?"("$2")":"")}')"
    v=$(listeners udp | awk '{printf "%s%s ", $1, ($2?"("$2")":"")}'); row info "Слушают снаружи (udp)" "${v:-нет}"
    row info "Провайдерский фаервол" "проверь security group / firewall в панели VPS отдельно"

    section "Защита от перебора"
    if svc_active fail2ban; then
        row ok "fail2ban" "работает, jails: $(fail2ban-client status 2>/dev/null | sed -n 's/.*Jail list:[[:space:]]*//p')"
        v=$(fail2ban-client status sshd 2>/dev/null | awk '/Currently banned/{print $NF}'); row info "Забанено сейчас (sshd)" "${v:-?}"
    else row warn "fail2ban" "не работает"; fi
    if svc_active crowdsec || svc_active sshguard; then row info "Альтернатива" "crowdsec/sshguard активен"; fi

    section "Ядро и сеть"
    v=$(sysctl_get net.ipv4.tcp_congestion_control); if [[ $v == bbr ]]; then row ok "TCP congestion" "bbr"; else row info "TCP congestion" "${v:-?}"; fi
    row info "ip_forward v4/v6" "$(sysctl_get net.ipv4.ip_forward)/$(sysctl_get net.ipv6.conf.all.forwarding)"
    if [[ -f $SYSCTL_CONF ]]; then row ok "sysctl server-safe" "$SYSCTL_CONF"; else row info "sysctl server-safe" "не применён"; fi
    v=$(swapon --show --noheadings 2>/dev/null | awk '{print $1" "$3}' | paste -sd, -); row info "Swap" "${v:-нет}"

    section "Обслуживание"
    if apt-config dump 2>/dev/null | grep -q 'APT::Periodic::Unattended-Upgrade "1"'; then row ok "Автообновления" "включены"; else row warn "Автообновления" "выключены"; fi
    if [[ -f $TG_ENV ]] && grep -q ssh-login-notify /etc/pam.d/sshd 2>/dev/null; then row ok "Telegram-уведомления" "включены"; else row info "Telegram-уведомления" "нет"; fi
    if systemctl is-enabled --quiet server-safe-check.timer 2>/dev/null; then row ok "Периодическая проверка" "включена (server-safe schedule status)"; else row info "Периодическая проверка" "выключена (server-safe schedule on daily)"; fi
    if [[ -f $CONF_FILE ]]; then row info "Сохранённый конфиг" "$CONF_FILE"; fi
    row info "Лог / бэкапы" "$LOG_FILE, $BACKUP_ROOT"
    echo
    printf '%s\n' "Итог: ${C_RED}проблем: ${N_BAD}${C_NC}, ${C_YELLOW}предупреждений: ${N_WARN}${C_NC}"
}

# ---------- проверки и планирование ----------
detect_firewall() {   # -> FW_MODE=ufw|none
    FW_MODE=none
    case $FIREWALL in
        ufw)  FW_MODE=ufw; return 0 ;;
        none) return 0 ;;
    esac
    if svc_active firewalld; then warn "Найден активный firewalld — ufw не трогаю"; return 0; fi
    if ufw_active; then FW_MODE=ufw; return 0; fi
    if systemctl is-enabled --quiet netfilter-persistent 2>/dev/null; then
        warn "Найден netfilter-persistent (типично для Oracle Cloud и др.) — ufw не трогаю"; return 0
    fi
    if command -v iptables-save >/dev/null 2>&1 \
       && iptables-save 2>/dev/null | grep '^-A' | grep -qvE 'DOCKER|f2b|ufw|KUBE|cali|CNI|LIBVIRT'; then
        warn "Найдены сторонние правила iptables — ufw не трогаю (запусти с --firewall ufw, если уверен)"; return 0
    fi
    FW_MODE=ufw
}

validate() {
    [[ $NEW_USER =~ ^[a-z_][a-z0-9_-]{0,31}$ ]] || die "Некорректное имя пользователя: $NEW_USER"
    [[ $NEW_USER != root ]] || die "Нужен обычный пользователь, не root"
    [[ $SSH_PORT =~ ^[0-9]+$ ]] && ((SSH_PORT >= 1 && SSH_PORT <= 65535)) || die "Некорректный SSH-порт: $SSH_PORT"
    [[ $ROOT_LOGIN == no || $ROOT_LOGIN == prohibit-password ]] || die "--root-login: no | prohibit-password"
    [[ $CHECK_SCHEDULE =~ ^(off|daily|weekly|([01][0-9]|2[0-3]):[0-5][0-9])$ ]] || die "--check-schedule: off | daily | weekly | HH:MM"
    [[ $FIREWALL =~ ^(auto|ufw|none)$ ]] || die "--firewall: auto | ufw | none"
    [[ $FAIL2BAN =~ ^(auto|yes|no)$ ]] || die "--fail2ban: auto | yes | no"
    [[ $SSH_MAX_RETRY =~ ^[0-9]+$ ]] || die "--max-retry должно быть числом"
    [[ $CONFIRM_TIMEOUT =~ ^[0-9]+$ ]] || die "--confirm-timeout должно быть числом"
    [[ -z $AUTO_REBOOT || $AUTO_REBOOT =~ ^([01][0-9]|2[0-3]):[0-5][0-9]$ ]] || die "--auto-reboot: формат HH:MM"
    [[ -z $SWAP || $SWAP == auto || $SWAP =~ ^[0-9]+[MG]$ ]] || die "--swap: auto или размер вида 512M / 2G"
    [[ -z $TIMEZONE || -e /usr/share/zoneinfo/$TIMEZONE ]] || die "Неизвестный часовой пояс: $TIMEZONE"
    [[ -z $GITHUB_USER || $GITHUB_USER =~ ^[A-Za-z0-9-]+$ ]] || die "Некорректный GitHub-логин"
    local p
    IFS=',' read -ra _pl <<<"$ALLOW_PORTS"
    for p in "${_pl[@]}"; do
        p=${p//[[:space:]]/}
        if [[ -n $p && ! $p =~ ^[0-9]{1,5}(:[0-9]{1,5})?(/(tcp|udp))?$ ]]; then die "Некорректный порт в --allow-ports: $p"; fi
    done
    if [[ $SSH_PORT != "$CUR_PORT" ]]; then
        if ss -H -ltnp "sport = :$SSH_PORT" 2>/dev/null | grep -q .; then die "Порт $SSH_PORT уже занят другим сервисом"; fi
    fi
}

keys_possible() {   # есть ли вообще откуда взять ключ — проверяем ДО изменений
    local home
    if [[ -n $PUBKEY || -n $PUBKEY_FILE || -n $GITHUB_USER ]]; then return 0; fi
    if getent passwd "$NEW_USER" >/dev/null; then
        home=$(getent passwd "$NEW_USER" | cut -d: -f6)
        if [[ -s $home/.ssh/authorized_keys ]]; then return 0; fi
    fi
    if [[ -s /root/.ssh/authorized_keys ]]; then return 0; fi
    ((INTERACTIVE))
}

# ---------- шаги ----------
step_prepare() {
    step "Подготовка (VPS)"
    if command -v cloud-init >/dev/null 2>&1; then
        info "Жду завершения cloud-init (до 3 минут)..."
        run timeout 180 cloud-init status --wait >/dev/null 2>&1 || true
    fi
    if pgrep -x "apt|apt-get|dpkg|unattended-upgr" >/dev/null 2>&1; then
        info "Сейчас работает apt/dpkg — apt будет ждать освобождения блокировки"
    fi
}

step_packages() {
    step "Пакеты и обновления"
    export DEBIAN_FRONTEND=noninteractive NEEDRESTART_MODE=a
    local want=(sudo curl ca-certificates openssh-server iproute2) missing=() p
    if [[ $FW_MODE == ufw ]]; then want+=(ufw); fi
    if [[ $F2B_ON == yes ]]; then want+=(fail2ban python3-systemd); fi
    if yes_ AUTO_UPDATES; then want+=(unattended-upgrades); fi
    for p in "${want[@]}"; do if ! pkg_installed "$p"; then missing+=("$p"); fi; done
    local apt_opts=(-y -o DPkg::Lock::Timeout=180 -o Dpkg::Options::=--force-confold)
    if [[ $UPGRADE == yes || ${#missing[@]} -gt 0 ]]; then
        run apt-get update -qq -o DPkg::Lock::Timeout=180
    fi
    if [[ $UPGRADE == yes ]]; then run apt-get "${apt_opts[@]}" upgrade; else info "apt upgrade пропущен (--no-upgrade / повторный запуск)"; fi
    if ((${#missing[@]})); then
        info "Устанавливаю: ${missing[*]}"
        run apt-get install "${apt_opts[@]}" "${missing[@]}"
    else
        skip "Нужные пакеты установлены"
    fi
}

step_user() {
    step "Пользователь ${NEW_USER}"
    local created=0 others
    others=$(getent group sudo | cut -d: -f4)
    if [[ -n $others ]]; then info "Уже есть пользователи с sudo: $others"; fi
    if id "$NEW_USER" &>/dev/null; then
        skip "Пользователь существует"
    else
        run useradd -m -s /bin/bash "$NEW_USER"; created=1; ok "Пользователь создан"
    fi
    if ! id -nG "$NEW_USER" 2>/dev/null | grep -qw sudo; then run usermod -aG sudo "$NEW_USER"; ok "Добавлен в группу sudo"; fi

    if yes_ SUDO_NOPASSWD; then
        printf '%s ALL=(ALL) NOPASSWD:ALL\n' "$NEW_USER" | put_file "/etc/sudoers.d/90-${NEW_USER}" 440
        if ((CHANGED)) && ! ((DRY)); then visudo -cf "/etc/sudoers.d/90-${NEW_USER}" >/dev/null || { rm -f "/etc/sudoers.d/90-${NEW_USER}"; die "Ошибка в sudoers"; }; fi
        if ((!CHANGED)); then skip "sudo без пароля"; fi
    elif ((created)) && ! ((DRY)); then
        if ((INTERACTIVE)); then info "Задай пароль для ${NEW_USER} (нужен для sudo):"; passwd "$NEW_USER"
        else warn "У ${NEW_USER} нет пароля — sudo не заработает. Выполни: passwd ${NEW_USER}"; note "Задай пароль: passwd ${NEW_USER} (или используй --sudo-nopasswd)"; fi
    fi
}

# Проверка, сбор и установка ключей (используется и в setup, и в add-key)
install_keys() {   # install_keys USER RAWFILE
    local user=$1 raw=$2 home grp valid line existing
    if ! getent passwd "$user" >/dev/null; then info "[dry-run] ключи будут установлены после создания пользователя"; return 0; fi
    home=$(getent passwd "$user" | cut -d: -f6); grp=$(id -gn "$user")
    valid=$(mktemp); TMP_FILES+=("$valid")
    existing="$home/.ssh/authorized_keys"
    if [[ -s $existing ]]; then cat "$existing" >> "$raw"; fi
    while IFS= read -r line || [[ -n $line ]]; do
        if [[ -z $line || $line == \#* ]]; then continue; fi
        if ssh-keygen -l -f /dev/stdin <<<"$line" &>/dev/null; then printf '%s\n' "$line" >> "$valid"
        else warn "Пропущена некорректная строка ключа"; fi
    done < "$raw"
    [[ -s $valid ]] || die "Нет ни одного валидного публичного ключа — пароль отключать нельзя, прерываю."
    sort -u "$valid" -o "$valid"
    run install -d -m 700 -o "$user" -g "$grp" "$home/.ssh"
    put_file "$existing" 600 "$user:$grp" < "$valid"
    if ((CHANGED)); then ok "Ключи обновлены для $user"; else skip "Ключи $user"; fi
    if ! ((DRY)); then ssh-keygen -l -f "$existing" | sed 's/^/        /'; fi
}
gather_keys() {   # gather_keys OUTFILE
    local out=$1
    if [[ -n $PUBKEY ]]; then printf '%s\n' "$PUBKEY" >> "$out"; fi
    if [[ -n $PUBKEY_FILE ]]; then
        [[ -r $PUBKEY_FILE ]] || die "Файл ключей не найден: $PUBKEY_FILE"
        cat "$PUBKEY_FILE" >> "$out"
    fi
    if [[ -n $GITHUB_USER ]]; then
        if curl -fsS --max-time 15 "https://github.com/${GITHUB_USER}.keys" >> "$out" 2>/dev/null; then info "Ключи загружены с GitHub (${GITHUB_USER})"
        else warn "Не удалось получить ключи с GitHub (${GITHUB_USER})"; fi
    fi
}
step_keys() {
    step "SSH-ключи"
    local raw home line=""
    raw=$(mktemp); TMP_FILES+=("$raw")
    gather_keys "$raw"
    home=$(getent passwd "$NEW_USER" 2>/dev/null | cut -d: -f6 || true)
    if [[ ! -s $raw && -n $home && -s $home/.ssh/authorized_keys ]]; then info "Использую уже установленные ключи $NEW_USER"; fi
    if [[ ! -s $raw && ( -z $home || ! -s $home/.ssh/authorized_keys ) && -s /root/.ssh/authorized_keys ]]; then
        cat /root/.ssh/authorized_keys >> "$raw"; info "Ключи взяты из /root/.ssh/authorized_keys"
    fi
    if [[ ! -s $raw && ( -z $home || ! -s $home/.ssh/authorized_keys ) ]] && ((INTERACTIVE)); then
        info "Ключа нет. На своём компьютере: ssh-keygen -t ed25519 ; cat ~/.ssh/id_ed25519.pub"
        read -rp "Вставь публичный ключ: " line || line=""
        if [[ -n $line ]]; then printf '%s\n' "$line" >> "$raw"; fi
    fi
    install_keys "$NEW_USER" "$raw"
}

step_firewall() {
    step "Firewall"
    if [[ $FW_MODE != ufw ]]; then
        warn "ufw не настраивается (режим: ${FIREWALL}). Открой нужные порты в своём фаерволе сам."
        note "Фаервол не настроен server-safe — проверь порты вручную"
        return 0
    fi
    local p rule extra=()
    if grep -q '^IPV6=' /etc/default/ufw 2>/dev/null; then
        if [[ -e /proc/net/if_inet6 ]]; then run sed -i 's/^IPV6=.*/IPV6=yes/' /etc/default/ufw
        else run sed -i 's/^IPV6=.*/IPV6=no/' /etc/default/ufw; fi
    fi
    # порты уже работающих сервисов: чтобы включение ufw ничего не «уронило»
    if ! ufw_active; then
        local lp
        lp=$(listeners tcp | awk '{print $1}')
        for p in $lp; do
            if [[ " ${SSH_PORTS_ALL} " == *" $p "* ]] || [[ ",${ALLOW_PORTS}," == *",${p}/tcp,"* || ",${ALLOW_PORTS}," == *",${p},"* ]]; then continue; fi
            extra+=("$p")
        done
        if ((${#extra[@]})); then
            warn "Сейчас снаружи слушают TCP-порты: ${extra[*]} (после включения ufw они закроются)"
            if [[ -z ${OPEN_LISTENING:-} ]] && ((INTERACTIVE)); then
                local a=""; read -rp "Открыть их, чтобы сервисы продолжили работать? (yes/no) [yes]: " a || a=""
                OPEN_LISTENING=${a:-yes}; norm_bool OPEN_LISTENING
            fi
            OPEN_LISTENING=${OPEN_LISTENING:-yes}
            if [[ $OPEN_LISTENING == yes ]]; then
                for p in "${extra[@]}"; do runq ufw allow "${p}/tcp"; done
                note "Открыты порты работающих сервисов: ${extra[*]} (закрой лишние: server-safe deny ПОРТ)"
            else
                note "Порты ${extra[*]} будут недоступны извне (--strict-firewall)"
            fi
        fi
    fi
    runq ufw default deny incoming
    runq ufw default allow outgoing
    for p in $SSH_PORTS_ALL; do runq ufw allow "${p}/tcp"; done   # старый и новый порт SSH
    IFS=',' read -ra _pl <<<"$ALLOW_PORTS"
    for rule in "${_pl[@]}"; do rule=${rule//[[:space:]]/}; if [[ -n $rule ]]; then runq ufw allow "$rule"; fi; done
    if ufw_active; then skip "ufw уже включён (правила дополнены)"; else runq ufw --force enable; ok "ufw включён"; fi
    if svc_active docker; then note "Docker: опубликованные порты обходят ufw — биндь их на 127.0.0.1 или используй ufw-docker"; fi
    if yes_ FORWARDING; then note "Форвардинг включён: ufw по умолчанию DROP-ит пересылаемые пакеты. Для NAT/VPN/AP настрой DEFAULT_FORWARD_POLICY в /etc/default/ufw и правила в /etc/ufw/before.rules"; fi
    note "Если у VPS-провайдера есть внешний firewall/security group — открой там SSH-порт ${SSH_PORT} и остальные нужные"
}

ssh_conf_content() {
    local kbd="KbdInteractiveAuthentication no"
    local ver major minor
    ver=$(dpkg-query -W -f='${Version}' openssh-server 2>/dev/null || true)
    if [[ $ver =~ ^([0-9]+:)?([0-9]+)\.([0-9]+) ]]; then
        major=${BASH_REMATCH[2]}; minor=${BASH_REMATCH[3]}
        if ((major * 100 + minor < 807)); then kbd="ChallengeResponseAuthentication no"; fi
    fi
    cat <<EOF
# Managed by server-safe v${PROG_VERSION} (имя 00-*, чтобы побеждать 50-cloud-init.conf и т.п.)
Port ${SSH_PORT}
PermitRootLogin ${ROOT_LOGIN}
PubkeyAuthentication yes
PasswordAuthentication no
${kbd}
AuthenticationMethods publickey
PermitEmptyPasswords no
UsePAM yes
MaxAuthTries ${SSH_MAX_RETRY}
MaxSessions 10
LoginGraceTime 30
X11Forwarding no
LogLevel VERBOSE
ClientAliveInterval 300
ClientAliveCountMax 2
EOF
    if yes_ RESTRICT_USERS; then echo "AllowUsers ${NEW_USER}"; fi
}

ssh_effective_ok() {
    refresh_sshd_t
    [[ $(sshd_ports) == "$SSH_PORT" ]] \
        && [[ $(sshd_eff passwordauthentication) == no ]] \
        && [[ $(sshd_eff permitrootlogin) == "$ROOT_LOGIN" ]] \
        && [[ $(sshd_eff pubkeyauthentication) == yes ]] \
        && [[ $(sshd_eff maxauthtries) == "$SSH_MAX_RETRY" ]]
}

apply_ssh() {   # применяет конфиг, учитывая socket activation (Ubuntu)
    local unit; unit=$(ssh_unit)
    if sock_active; then
        run systemctl daemon-reload
        run systemctl restart ssh.socket
        run systemctl try-restart "$unit" || true
        if ! ((DRY)) && ! wait_port "$SSH_PORT"; then
            warn "ssh.socket не применил порт — отключаю socket activation"
            systemctl disable --now ssh.socket >/dev/null 2>&1 || true
            systemctl enable "$unit" >/dev/null 2>&1 || true
            systemctl restart "$unit"
        fi
    else
        run systemctl enable "$unit" >/dev/null 2>&1 || true
        run systemctl restart "$unit"
    fi
}

cancel_rollback_timer() { systemctl stop server-safe-rollback.timer server-safe-rollback.service >/dev/null 2>&1 || true; }
schedule_rollback() {
    local m=$1
    if ((m > 0)); then
        cancel_rollback_timer
        systemd-run --quiet --unit=server-safe-rollback --on-active="${m}m" "$INSTALL_PATH" rollback-ssh \
            && info "Авто-откат SSH через ${m} мин, если не подтвердишь (server-safe confirm)"
    fi
}
pending_val() { sed -n "s/^$1=//p" "$PENDING" 2>/dev/null | head -1; }

finalize_ssh() {   # подтверждение: закрыть старый порт, снять таймер, убрать маркер
    local oldport newport
    oldport=$(pending_val oldport); newport=$(pending_val newport)
    cancel_rollback_timer
    if [[ -n $oldport && $oldport != "$newport" ]] && ufw_active; then
        ufw delete allow "${oldport}/tcp" >/dev/null 2>&1 || true
        if [[ $oldport == 22 ]]; then ufw delete allow OpenSSH >/dev/null 2>&1 || true; fi
        ok "Старый порт ${oldport} закрыт в ufw"
    fi
    rm -f "$PENDING" "$STATE_DIR/ssh.prev"
}
rollback_ssh() {
    if [[ ! -f $PENDING ]]; then info "Нет изменений SSH, ожидающих подтверждения"; return 0; fi
    local oldport; oldport=$(pending_val oldport)
    warn "Откатываю изменения SSH..."
    if [[ -f $STATE_DIR/ssh.prev ]]; then cp -a "$STATE_DIR/ssh.prev" "$SSH_CONF"; else rm -f "$SSH_CONF"; fi
    if sshd -t; then
        SSH_PORT=${oldport:-22}
        if ufw_active; then ufw allow "${SSH_PORT}/tcp" >/dev/null 2>&1 || true; fi
        apply_ssh
        ok "SSH возвращён на порт ${SSH_PORT}"
    else
        warn "sshd -t не проходит после отката — проверь /etc/ssh вручную"
    fi
    cancel_rollback_timer
    rm -f "$PENDING" "$STATE_DIR/ssh.prev"
}

step_ssh() {
    step "SSH"
    mkdir -p /etc/ssh/sshd_config.d
    # drop-in каталог должен подключаться в самом начале основного конфига (Debian 11 и др.)
    if ! grep -Eqi '^[[:space:]]*Include[[:space:]]+/etc/ssh/sshd_config\.d/' /etc/ssh/sshd_config; then
        backup_file /etc/ssh/sshd_config; record_managed /etc/ssh/sshd_config
        run sed -i '1i Include /etc/ssh/sshd_config.d/*.conf' /etc/ssh/sshd_config
        info "В sshd_config добавлен Include sshd_config.d"
    fi
    local prev_exists=0
    if [[ -f $SSH_CONF ]]; then prev_exists=1; if ! ((DRY)); then mkdir -p "$STATE_DIR"; cp -a "$SSH_CONF" "$STATE_DIR/ssh.prev"; fi; fi
    ssh_conf_content | put_file "$SSH_CONF" 644
    if ((DRY)); then return 0; fi
    if ((!CHANGED)) && ssh_effective_ok && port_listening "$SSH_PORT"; then
        rm -f "$STATE_DIR/ssh.prev"; skip "SSH (порт ${SSH_PORT}, вход только по ключам)"; return 0
    fi
    if ((!prev_exists)); then rm -f "$STATE_DIR/ssh.prev"; fi

    if ! sshd -t; then
        if ((prev_exists)); then cp -a "$STATE_DIR/ssh.prev" "$SSH_CONF"; else rm -f "$SSH_CONF"; fi
        die "sshd -t нашёл ошибку в конфигурации — изменения откатены"
    fi
    printf 'oldport=%s\nnewport=%s\ntime=%s\n' "$CUR_PORT" "$SSH_PORT" "$(date +%s)" > "$PENDING"
    local tmo=$CONFIRM_TIMEOUT
    schedule_rollback "$tmo"
    apply_ssh
    if ! wait_port "$SSH_PORT"; then rollback_ssh; die "sshd не слушает порт ${SSH_PORT} — изменения откатены"; fi
    ok "sshd слушает порт ${SSH_PORT}"
    if ! ssh_effective_ok; then
        warn "Эффективная конфигурация sshd отличается от желаемой (другой drop-in или Match-блок?):"
        grep -RniE '^\s*(PasswordAuthentication|PermitRootLogin|Port|Match)\b' /etc/ssh/sshd_config /etc/ssh/sshd_config.d 2>/dev/null | sed 's/^/        /' || true
        note "Проверь эффективный конфиг: sshd -T | grep -Ei 'passwordauth|permitroot|^port'"
    fi

    if ((INTERACTIVE)); then
        echo
        echo "${C_RED}ВАЖНО!${C_NC} Не закрывая эту сессию, проверь вход в НОВОМ терминале:"
        echo "  ssh -i ~/.ssh/КЛЮЧ -p ${SSH_PORT} ${NEW_USER}@$(server_ip)"
        echo "  (если у VPS есть внешний firewall/security group — порт ${SSH_PORT} должен быть открыт и там)"
        local answer=""
        read -rp "Вход успешен? (yes/no): " answer || answer=""
        if [[ ${answer,,} == y || ${answer,,} == yes ]]; then finalize_ssh
        else rollback_ssh; die "Вход не подтверждён — SSH откатён"; fi
    elif ((tmo > 0)); then
        warn "Проверь вход и выполни: sudo server-safe confirm   (иначе через ${tmo} мин SSH откатится)"
        note "SSH ждёт подтверждения: sudo server-safe confirm"
    else
        finalize_ssh
        warn "Неинтерактивный режим: убедись, что вход по ключу работает, пока сессия открыта"
    fi
}

step_fail2ban() {
    step "fail2ban"
    if [[ $F2B_ON != yes ]]; then info "fail2ban пропущен (${F2B_REASON})"; return 0; fi
    local ignore="127.0.0.1/8 ::1"
    if [[ -n $IGNORE_IPS ]]; then ignore+=" $IGNORE_IPS"; fi
    if [[ $IGNORE_SELF == yes && -n ${SELF_IP:-} ]]; then ignore+=" $SELF_IP"; info "Мой IP ${SELF_IP} добавлен в белый список fail2ban"; fi
    # journalmatch по _COMM: с OpenSSH 9.8+ логи идут от процесса sshd-session, а не sshd
    put_file "$F2B_CONF" 644 <<EOF
# Managed by server-safe v${PROG_VERSION}
[DEFAULT]
bantime  = ${BAN_TIME}
findtime = ${FIND_TIME}
maxretry = 5
ignoreip = ${ignore}

[sshd]
enabled      = true
port         = ${SSH_PORT}
backend      = systemd
journalmatch = _COMM=sshd + _COMM=sshd-session
maxretry     = ${SSH_MAX_RETRY}
bantime      = ${SSH_BAN_TIME}
EOF
    if ((DRY)); then return 0; fi
    run systemctl enable fail2ban >/dev/null 2>&1 || true
    if ((CHANGED)) || ! svc_active fail2ban; then run systemctl restart fail2ban; sleep 2; fi
    if fail2ban-client status sshd >/dev/null 2>&1; then
        if ((CHANGED)); then ok "fail2ban настроен, jail sshd активен"; else skip "fail2ban"; fi
    else
        warn "jail sshd не поднялся — смотри: journalctl -u fail2ban -n 30"
        note "fail2ban: jail sshd не работает"
    fi
    # recidive (повторные нарушители) — только если fail2ban пишет лог в файл
    local lt; lt=$(fail2ban-client get logtarget 2>/dev/null | tail -1 || true)
    if [[ $lt == /* ]]; then
        put_file "$F2B_RECIDIVE" 644 <<EOF
# Managed by server-safe v${PROG_VERSION}
[recidive]
enabled  = true
bantime  = 1w
findtime = 1d
maxretry = 3
EOF
        if ((CHANGED)); then
            fail2ban-client reload >/dev/null 2>&1 || true; sleep 1
            if ! fail2ban-client status recidive >/dev/null 2>&1; then rm -f "$F2B_RECIDIVE"; fail2ban-client reload >/dev/null 2>&1 || true; warn "recidive не поднялся, отключён"
            else ok "Включён recidive (бан повторных нарушителей на неделю)"; fi
        fi
    fi
}

step_sysctl() {
    step "sysctl (BBR, форвардинг, харденинг)"
    local content
    content="# Managed by server-safe v${PROG_VERSION}"$'\n'
    if ((!IS_CONTAINER)); then modprobe tcp_bbr 2>/dev/null || true; fi
    if sysctl -n net.ipv4.tcp_available_congestion_control 2>/dev/null | grep -qw bbr; then
        content+=$'net.core.default_qdisc=fq\nnet.ipv4.tcp_congestion_control=bbr\n'
        if ((!DRY && !IS_CONTAINER)); then printf 'tcp_bbr\n' > /etc/modules-load.d/bbr.conf; fi
    else info "BBR недоступен в этом ядре/виртуализации — пропускаю"; fi
    if yes_ FORWARDING; then
        # при IPv6-forwarding без accept_ra=2 пропадает IPv6-маршрут по умолчанию (VPS остаётся без v6)
        content+=$'net.ipv4.ip_forward=1\nnet.ipv6.conf.all.forwarding=1\nnet.ipv6.conf.all.accept_ra=2\nnet.ipv6.conf.default.accept_ra=2\n'
    fi
    if yes_ HARDEN_SYSCTL; then
        content+=$'net.ipv4.conf.all.accept_redirects=0\nnet.ipv4.conf.default.accept_redirects=0\nnet.ipv6.conf.all.accept_redirects=0\nnet.ipv6.conf.default.accept_redirects=0\nnet.ipv4.conf.all.send_redirects=0\nnet.ipv4.conf.all.accept_source_route=0\nnet.ipv6.conf.all.accept_source_route=0\nnet.ipv4.tcp_syncookies=1\nnet.ipv4.icmp_echo_ignore_broadcasts=1\nfs.protected_hardlinks=1\nfs.protected_symlinks=1\nfs.protected_regular=2\nfs.protected_fifos=2\nkernel.dmesg_restrict=1\nkernel.kptr_restrict=2\n'
    fi
    printf '%s' "$content" | put_file "$SYSCTL_CONF" 644
    if ((DRY)); then return 0; fi
    if ((CHANGED)); then
        local line failed=()
        while IFS= read -r line; do
            if [[ -z $line || $line == \#* ]]; then continue; fi
            sysctl -w "$line" >/dev/null 2>&1 || failed+=("${line%%=*}")
        done < "$SYSCTL_CONF"
        ok "sysctl применён"
        if ((${#failed[@]})); then warn "Не применились (контейнер/ядро): ${failed[*]}"; fi
    else skip "sysctl"; fi
    if yes_ FORWARDING; then note "IP-forwarding включён — убедись, что он тебе действительно нужен (VPN/прокси/NAT)"; fi
}

step_system() {
    step "Система (время, hostname, journal, swap)"
    local did=0
    if [[ -n $TIMEZONE && $(timedatectl show -p Timezone --value 2>/dev/null || true) != "$TIMEZONE" ]]; then
        run timedatectl set-timezone "$TIMEZONE"; ok "Часовой пояс: $TIMEZONE"; did=1
    fi
    if [[ -n $NEW_HOSTNAME && $(hostname) != "$NEW_HOSTNAME" ]]; then
        run hostnamectl set-hostname "$NEW_HOSTNAME"
        if ! ((DRY)); then
            if grep -q '^127\.0\.1\.1' /etc/hosts; then sed -i "s/^127\.0\.1\.1.*/127.0.1.1 ${NEW_HOSTNAME}/" /etc/hosts
            else printf '127.0.1.1 %s\n' "$NEW_HOSTNAME" >> /etc/hosts; fi
            if [[ -d /etc/cloud/cloud.cfg.d ]]; then printf 'preserve_hostname: true\n' | put_file /etc/cloud/cloud.cfg.d/99-server-safe-hostname.cfg 644; fi
        fi
        ok "Hostname: $NEW_HOSTNAME"; did=1
    fi
    if [[ -n $JOURNAL_LIMIT ]]; then
        printf '# Managed by server-safe\n[Journal]\nSystemMaxUse=%s\n' "$JOURNAL_LIMIT" | put_file "$JOURNAL_CONF" 644
        if ((CHANGED)); then run systemctl restart systemd-journald; ok "Лимит journald: $JOURNAL_LIMIT"; did=1; fi
    fi
    if [[ -n $SWAP ]]; then setup_swap; did=1; fi
    if ((!did)); then skip "Системные параметры"; fi
}
setup_swap() {
    local size=$SWAP mem_kb fstype free_b need_b
    if swapon --show --noheadings 2>/dev/null | grep -q .; then skip "Swap уже есть"; return 0; fi
    if ((IS_CONTAINER)); then warn "Контейнер — swap создать нельзя"; return 0; fi
    mem_kb=$(awk '/MemTotal/{print $2}' /proc/meminfo)
    if [[ $size == auto ]]; then
        if ((mem_kb < 2097152)); then size=1G; else info "RAM ≥ 2 ГБ — swap (auto) не нужен"; return 0; fi
    fi
    fstype=$(findmnt -no FSTYPE / 2>/dev/null || true)
    if [[ $fstype == btrfs || $fstype == zfs ]]; then warn "Корень на $fstype — swap-файл пропущен (нужна особая настройка)"; return 0; fi
    need_b=$(numfmt --from=iec "$size")
    free_b=$(df --output=avail -B1 / | tail -1 | tr -d ' ')
    if ((free_b < need_b + 1073741824)); then warn "Мало места на диске для swap $size"; return 0; fi
    run fallocate -l "$size" /swapfile
    run chmod 600 /swapfile
    runq mkswap /swapfile
    run swapon /swapfile
    if ! ((DRY)) && ! grep -q '^/swapfile' /etc/fstab; then backup_file /etc/fstab; printf '/swapfile none swap sw 0 0\n' >> /etc/fstab; fi
    ok "Создан swap $size"
}

step_updates() {
    step "Автообновления безопасности"
    if ! yes_ AUTO_UPDATES; then info "Пропущено (--no-auto-updates)"; return 0; fi
    put_file /etc/apt/apt.conf.d/20auto-upgrades 644 <<'EOF'
APT::Periodic::Update-Package-Lists "1";
APT::Periodic::Unattended-Upgrade "1";
EOF
    local c1=$CHANGED
    if [[ -n $AUTO_REBOOT ]]; then
        put_file /etc/apt/apt.conf.d/52server-safe-unattended 644 <<EOF
Unattended-Upgrade::Automatic-Reboot "true";
Unattended-Upgrade::Automatic-Reboot-Time "${AUTO_REBOOT}";
Unattended-Upgrade::Remove-Unused-Dependencies "true";
EOF
        if ((CHANGED)); then c1=1; fi
    fi
    if ((c1)); then ok "Автообновления включены${AUTO_REBOOT:+, перезагрузка в $AUTO_REBOOT}"; else skip "Автообновления"; fi
    if [[ -z $AUTO_REBOOT ]]; then note "Автоперезагрузка выключена: после обновлений ядра перезагружай вручную (audit покажет «Перезагрузка»)"; fi
}

write_notify_script() {
    put_file "$TG_NOTIFY" 700 <<'NOTIFY_EOF'
#!/usr/bin/env bash
# Managed by server-safe. Вызывается из PAM (pam_exec) при входе по SSH.
[[ "${PAM_TYPE:-open_session}" == "open_session" ]] || exit 0
# shellcheck disable=SC1091
. /etc/server-safe/telegram.env

proxy=()
[[ -n "${SOCKS_ADDR:-}" ]] && proxy=(--proxy "socks5h://${SOCKS_ADDR}")

if [[ -n "${NOTIFY_TEXT:-}" ]]; then
    msg=$NOTIFY_TEXT
else
    msg=$(printf '🔐 SSH вход на %s\n👤 Пользователь: %s\n🌐 IP: %s\n📅 %s' \
        "$(hostname)" "${PAM_USER:-?}" "${PAM_RHOST:-локально}" "$(date '+%Y-%m-%d %H:%M:%S %Z')")
fi

send() {
    curl -sS --max-time 10 "${proxy[@]}" -K - \
        --data-urlencode "chat_id=${CHAT_ID}" \
        --data-urlencode "text=${msg}" <<CURL_EOF
url = "https://api.telegram.org/bot${BOT_TOKEN}/sendMessage"
CURL_EOF
}

if [[ -n "${NOTIFY_SYNC:-}" ]]; then send; else send >/dev/null 2>&1 & fi
exit 0
NOTIFY_EOF
}
load_tg_env() {   # подхватывает уже сохранённые токен/chat/прокси (файл наш, root:600)
    local t c sk
    # shellcheck disable=SC1090
    t=$( . "$TG_ENV"; printf '%s' "${BOT_TOKEN:-}" )
    # shellcheck disable=SC1090
    c=$( . "$TG_ENV"; printf '%s' "${CHAT_ID:-}" )
    # shellcheck disable=SC1090
    sk=$( . "$TG_ENV"; printf '%s' "${SOCKS_ADDR:-}" )
    TG_TOKEN=$t; TG_CHAT_ID=$c; TG_SOCKS=$sk
}
tg_test() {
    local out
    out=$(NOTIFY_SYNC=1 PAM_TYPE=open_session PAM_USER="${1:-test}" PAM_RHOST="test" NOTIFY_TEXT="${2:-}" "$TG_NOTIFY" 2>&1 || true)
    grep -q '"ok":true' <<<"$out"
}
step_telegram() {
    step "Telegram-уведомления о входе"
    if ! yes_ TELEGRAM; then info "Пропущено"; return 0; fi
    local prev_umask; prev_umask=$(umask); umask 077
    {
        printf 'BOT_TOKEN=%q\n' "$TG_TOKEN"
        printf 'CHAT_ID=%q\n' "$TG_CHAT_ID"
        printf 'SOCKS_ADDR=%q\n' "$TG_SOCKS"
    } | put_file "$TG_ENV" 600
    umask "$prev_umask"
    write_notify_script
    if ! grep -q 'ssh-login-notify' /etc/pam.d/sshd; then
        backup_file /etc/pam.d/sshd; record_managed /etc/pam.d/sshd
        run bash -c "echo 'session optional pam_exec.so quiet ${TG_NOTIFY}' >> /etc/pam.d/sshd"
        ok "PAM-хук добавлен"
    fi
    if ((DRY)); then return 0; fi
    if tg_test "$NEW_USER" "✅ server-safe настроил $(hostname)"; then ok "Тестовое сообщение доставлено"
    else warn "Telegram не ответил ok — проверь токен/chat id/прокси ($TG_ENV), затем: server-safe tg-test"; note "Telegram: тест не прошёл"; fi
}

save_conf() {
    local v
    {
        echo "# Сохранено server-safe v${PROG_VERSION} $(date '+%F %T'). Используется как значения по умолчанию при повторном запуске."
        for v in "${OPTVARS[@]}"; do
            if [[ $NOSAVE != *" $v "* && -n ${!v+x} ]]; then printf '%s="%s"\n' "$v" "${!v}"; fi
        done
    } | put_file "$CONF_FILE" 644
    if ! ((DRY)); then mkdir -p "$STATE_DIR"; printf 'version=%s\nlast_run=%s\n' "$PROG_VERSION" "$(date '+%F %T')" > "$STATE_DIR/state"; fi
}

# ---------- команды ----------
self_install() {
    if [[ -f $SCRIPT_PATH && $SCRIPT_PATH != "$INSTALL_PATH" ]] && ! cmp -s "$SCRIPT_PATH" "$INSTALL_PATH" 2>/dev/null; then
        run install -m 755 "$SCRIPT_PATH" "$INSTALL_PATH"
        ok "Скрипт установлен как ${INSTALL_PATH} (дальше: sudo server-safe audit)"
    fi
}

cmd_setup() {
    printf '%s\n' "${C_BOLD}=== server-safe v${PROG_VERSION}: настройка сервера ===${C_NC}"
    if ((DRY)); then warn "РЕЖИМ DRY-RUN: ничего не будет изменено"; fi
    if [[ -f $PENDING ]]; then
        warn "Есть неподтверждённые изменения SSH. Сначала: sudo server-safe confirm (или rollback-ssh)"
        die "Прерываю, чтобы не накладывать изменения поверх"
    fi
    refresh_sshd_t
    CUR_PORT=$(current_ssh_port)

    ask NEW_USER      "Имя пользователя с sudo" "admin"
    ask SSH_PORT      "SSH порт (пусто = оставить текущий ${CUR_PORT})" ""
    SSH_PORT=${SSH_PORT:-$CUR_PORT}
    ask ROOT_LOGIN    "Вход root по SSH: no | prohibit-password" "no"
    ask RESTRICT_USERS "AllowUsers только для ${NEW_USER}? (yes/no)" "no"
    ask SUDO_NOPASSWD "sudo без пароля? (yes/no)" "no"
    ask ALLOW_PORTS   "Доп. порты через запятую, напр. 443/tcp,443/udp (- = нет)" ""
    ask FORWARDING    "Включить IPv4/IPv6 forwarding? (yes/no)" "no"
    ask FIREWALL      "Firewall: auto | ufw | none" "auto"
    ask FAIL2BAN      "fail2ban: auto | yes | no" "auto"
    ask BAN_TIME      "Время бана fail2ban" "1h"
    ask SSH_BAN_TIME  "Время бана SSH" "24h"
    ask SSH_MAX_RETRY "Попыток SSH" "3"
    ask FIND_TIME     "Окно поиска попыток" "10m"
    ask AUTO_UPDATES  "Автообновления безопасности? (yes/no)" "yes"
    ask HARDEN_SYSCTL "sysctl-харденинг (редиректы, syncookies, ...)? (yes/no)" "yes"
    : "${IGNORE_IPS:=}" "${IGNORE_SELF:=yes}" "${AUTO_REBOOT:=}" "${SWAP:=}" "${TIMEZONE:=}" "${NEW_HOSTNAME:=}"
    : "${JOURNAL_LIMIT:=${DEF[JOURNAL_LIMIT]:-200M}}" "${PUBKEY:=}" "${PUBKEY_FILE:=}" "${GITHUB_USER:=${DEF[GITHUB_USER]:-}}"
    if [[ -z ${UPGRADE+x} ]]; then if [[ -f $STATE_DIR/state ]]; then UPGRADE=no; else UPGRADE=yes; fi; fi
    if [[ -z ${CONFIRM_TIMEOUT+x} ]]; then if ((INTERACTIVE)); then CONFIRM_TIMEOUT=10; else CONFIRM_TIMEOUT=0; fi; fi

    # Telegram: подхватываем уже настроенное
    if [[ -z ${TELEGRAM+x} ]]; then
        if [[ -n ${TG_TOKEN:-} || -n ${TG_CHAT_ID:-} ]]; then TELEGRAM=yes
        elif [[ -f $TG_ENV ]]; then TELEGRAM=yes; fi
    fi
    ask TELEGRAM "Telegram-уведомления о входе по SSH? (yes/no)" "no"
    for v in FORWARDING SUDO_NOPASSWD AUTO_UPDATES TELEGRAM RESTRICT_USERS HARDEN_SYSCTL IGNORE_SELF; do norm_bool "$v"; done
    if [[ -n ${OPEN_LISTENING:-} ]]; then norm_bool OPEN_LISTENING; fi
    if yes_ TELEGRAM; then
        if [[ -z ${TG_TOKEN:-} && -f $TG_ENV ]]; then load_tg_env; fi
        ask TG_TOKEN   "Telegram Bot Token" ""
        ask TG_CHAT_ID "Telegram Chat ID" ""
        ask TG_SOCKS   "SOCKS5 для Telegram host:port (- = без)" ""
        if [[ -z $TG_TOKEN || -z $TG_CHAT_ID ]]; then warn "Нет токена или chat id — Telegram пропускаю"; TELEGRAM=no; fi
    fi
    : "${TG_TOKEN:=}" "${TG_CHAT_ID:=}" "${TG_SOCKS:=}"
    if yes_ TELEGRAM; then ask CHECK_SCHEDULE "Периодическая проверка с алертами: off | daily | weekly | HH:MM" "daily"; fi
    : "${CHECK_SCHEDULE:=off}"

    validate
    SELF_IP=$(self_ip || true)
    SSH_PORTS_ALL="$CUR_PORT"
    if [[ $SSH_PORT != "$CUR_PORT" ]]; then SSH_PORTS_ALL="$CUR_PORT $SSH_PORT"; fi

    detect_firewall
    if [[ $FW_MODE != ufw && $SSH_PORT != "$CUR_PORT" && $FIREWALL == auto ]]; then
        warn "Не могу открыть новый порт во внешнем фаерволе — порт SSH оставляю ${CUR_PORT}"
        note "Порт SSH не менялся (внешний фаервол). Открой порт сам и запусти: server-safe --port N --firewall none"
        SSH_PORT=$CUR_PORT; SSH_PORTS_ALL=$CUR_PORT
    fi
    F2B_ON=yes; F2B_REASON=""
    case $FAIL2BAN in
        no)   F2B_ON=no; F2B_REASON="отключён опцией" ;;
        auto) if svc_active crowdsec || svc_active sshguard; then F2B_ON=no; F2B_REASON="уже работает crowdsec/sshguard"; fi ;;
    esac
    if ! keys_possible; then die "Нет источника SSH-ключей (--pubkey / --pubkey-file / --github-user / ключи у root). Пароль отключать без ключа нельзя."; fi

    echo
    echo "${C_BOLD}План:${C_NC}"
    kv "ОС / виртуализация:" "$OS_PRETTY / $VIRT"
    kv "Пользователь:" "$NEW_USER (sudo$(yes_ SUDO_NOPASSWD && echo ' без пароля'))"
    kv "SSH порт:" "$SSH_PORT (сейчас $CUR_PORT), root: $ROOT_LOGIN"
    kv "Firewall:" "$FW_MODE, доп. порты: ${ALLOW_PORTS:-нет}"
    kv "fail2ban:" "$F2B_ON ${F2B_REASON:+($F2B_REASON)}"
    kv "Forwarding / sysctl:" "$FORWARDING / харденинг $HARDEN_SYSCTL"
    kv "Автообновления:" "$AUTO_UPDATES ${AUTO_REBOOT:+(reboot $AUTO_REBOOT)}"
    kv "Telegram:" "$TELEGRAM"
    kv "Swap / TZ / hostname:" "${SWAP:-—} / ${TIMEZONE:-—} / ${NEW_HOSTNAME:-—}"
    if ((INTERACTIVE)); then
        local c=""; echo
        read -rp "Продолжить? (yes/no): " c || c=""
        if [[ ${c,,} != y && ${c,,} != yes ]]; then echo "Отменено"; exit 0; fi
    fi

    if ((!DRY)); then mkdir -p "$STATE_DIR" "$CONF_DIR"; self_install; fi
    step_prepare
    step_packages
    step_user
    step_keys
    step_firewall        # firewall ДО смены порта SSH
    step_ssh
    step_fail2ban
    step_sysctl
    step_system
    step_updates
    step_telegram
    step_check_schedule
    save_conf

    echo
    printf '%s\n' "${C_GREEN}${C_BOLD}=== Готово ===${C_NC}"
    echo "  ssh -i ~/.ssh/КЛЮЧ -p ${SSH_PORT} ${NEW_USER}@$(server_ip)"
    if ((${#ISSUES[@]})); then
        echo; echo "${C_YELLOW}На что обратить внимание:${C_NC}"
        local i; for i in "${ISSUES[@]}"; do echo "  • $i"; done
    fi
    echo
    echo "Дальше: ${C_BOLD}sudo server-safe audit${C_NC} (проверка), allow/deny/unban/add-key (см. --help)"
    echo "Лог: ${LOG_FILE}   Бэкапы: ${BACKUP_ROOT}"
}

cmd_add_key() {
    local raw; raw=$(mktemp); TMP_FILES+=("$raw")
    NEW_USER=${NEW_USER:-${DEF[NEW_USER]:-}}
    [[ -n $NEW_USER ]] || die "Укажи пользователя: --user NAME"
    : "${PUBKEY:=}" "${PUBKEY_FILE:=}" "${GITHUB_USER:=}"
    id "$NEW_USER" &>/dev/null || die "Пользователь $NEW_USER не существует"
    gather_keys "$raw"
    if [[ ! -s $raw && ${#ARGS[@]} -gt 0 ]]; then printf '%s\n' "${ARGS[*]}" >> "$raw"; fi
    [[ -s $raw ]] || die "Укажи ключ: --pubkey KEY | --pubkey-file F | --github-user LOGIN"
    install_keys "$NEW_USER" "$raw"
}
conf_set() {
    mkdir -p "$CONF_DIR"; touch "$CONF_FILE"
    if grep -q "^$1=" "$CONF_FILE"; then sed -i "s|^$1=.*|$1=\"$2\"|" "$CONF_FILE"; else printf '%s="%s"\n' "$1" "$2" >> "$CONF_FILE"; fi
}
cmd_allow() {
    local rule=${ARGS[0]:-}
    [[ $rule =~ ^[0-9]{1,5}(:[0-9]{1,5})?(/(tcp|udp))?$ ]] || die "Использование: server-safe allow 443/tcp"
    ufw allow "$rule"
    local cur=${DEF[ALLOW_PORTS]:-}
    if [[ ",$cur," != *",$rule,"* ]]; then conf_set ALLOW_PORTS "${cur:+$cur,}$rule"; fi
}
cmd_deny() {
    local rule=${ARGS[0]:-}
    [[ $rule =~ ^[0-9]{1,5}(:[0-9]{1,5})?(/(tcp|udp))?$ ]] || die "Использование: server-safe deny 443/tcp"
    ufw delete allow "$rule" || true
    local cur=${DEF[ALLOW_PORTS]:-} new
    new=$(tr ',' '\n' <<<"$cur" | grep -vxF "$rule" | paste -sd, - || true)
    conf_set ALLOW_PORTS "$new"
}
cmd_unban() {
    local ip=${ARGS[0]:-}
    [[ -n $ip ]] || die "Использование: server-safe unban IP"
    fail2ban-client unban "$ip"
}
cmd_tg_test() {
    [[ -x $TG_NOTIFY ]] || die "Telegram не настроен (server-safe setup)"
    if tg_test "tg-test" "🔔 Тест уведомления с $(hostname)"; then ok "Сообщение доставлено"; else die "Telegram не ответил ok — проверь $TG_ENV"; fi
}
cmd_confirm() {
    [[ -f $PENDING ]] || { info "Подтверждать нечего"; return 0; }
    finalize_ssh; ok "Изменения SSH подтверждены"
}
cmd_uninstall() {
    local c=""
    warn "Будут удалены/восстановлены файлы, созданные server-safe (ssh, fail2ban, sysctl, ...). Пользователи, пакеты и правила ufw останутся."
    if ((INTERACTIVE)); then read -rp "Продолжить? (yes/no): " c || c=""; if [[ ${c,,} != yes ]]; then echo "Отменено"; exit 0; fi; fi
    local f orig b
    if [[ -f $MANAGED_LIST ]]; then
        while IFS= read -r f; do
            [[ -n $f ]] || continue
            orig=""
            for b in $(ls -1d "$BACKUP_ROOT"/*/ 2>/dev/null | sort); do
                if [[ -e ${b%/}$f ]]; then orig="${b%/}$f"; break; fi
            done
            if [[ -n $orig ]]; then cp -a "$orig" "$f"; ok "Восстановлен: $f"; else rm -f "$f"; ok "Удалён: $f"; fi
        done < <(tac "$MANAGED_LIST")
    fi
    sed -i '/ssh-login-notify/d' /etc/pam.d/sshd 2>/dev/null || true
    systemctl disable --now server-safe-check.timer >/dev/null 2>&1 || true
    rm -f "$TG_NOTIFY" "$TG_ENV" "$PENDING" /etc/systemd/system/server-safe-check.timer /etc/systemd/system/server-safe-check.service
    cancel_rollback_timer
    sysctl --system >/dev/null 2>&1 || true
    sshd -t && systemctl restart "$(ssh_unit)" || warn "Проверь sshd вручную"
    systemctl restart fail2ban 2>/dev/null || true
    ok "Готово. Остались: $CONF_DIR, $STATE_DIR, $BACKUP_ROOT, $LOG_FILE"
}

# ---------- периодическая проверка с алертами ----------
cmd_check() {
    FINDINGS=(); N_BAD=0; N_WARN=0
    cmd_audit >/dev/null 2>&1 || true
    local n=${#FINDINGS[@]} f key="" prev_key="" prev_ts=0 now text="" send=0 line sev lab det
    local state="$STATE_DIR/last-check"
    now=$(date +%s)
    if ((n)); then
        key=$(for f in "${FINDINGS[@]}"; do cut -d'|' -f2 <<<"$f"; done | sort | sha256sum | cut -c1-16)
    fi
    if [[ -f $state ]]; then prev_key=$(sed -n 's/^key=//p' "$state"); prev_ts=$(sed -n 's/^ts=//p' "$state"); prev_ts=${prev_ts:-0}; fi

    if ((n)); then
        local nb=0 nw=0 body=""
        for f in "${FINDINGS[@]}"; do
            IFS='|' read -r sev lab det <<<"$f"
            if [[ $sev == bad ]]; then line="🔴 "; nb=$((nb + 1)); else line="🟡 "; nw=$((nw + 1)); fi
            body+="${line}${lab}: ${det}"$'\n'
        done
        text="⚠ $(hostname): проблем ${nb}, предупреждений ${nw}"$'\n'"${body}"
        if [[ $key != "$prev_key" ]] || ((now - prev_ts > 604800)); then send=1; fi
    else
        text="✅ $(hostname): проблем не найдено"
        if [[ -n $prev_key ]]; then send=1; fi
    fi
    if ((!QUIET)); then printf '%s\n' "$text"; fi
    _log "CHECK problems=${n} send=${send}"

    if ((NOTIFY && send)); then
        if [[ -x $TG_NOTIFY && -f $TG_ENV ]]; then
            if tg_test "check" "${text:0:3500}"; then
                mkdir -p "$STATE_DIR"; printf 'key=%s\nts=%s\n' "$key" "$now" > "$state"
                _log "CHECK notified"
            else
                _log "CHECK telegram failed"; warn "Telegram не ответил ok (повторю при следующей проверке)"
            fi
        else
            warn "Telegram не настроен (server-safe setup) — алерт только в логе"
        fi
    fi
    if ((n && !NOTIFY)); then exit 1; fi
}

schedule_on() {   # schedule_on daily|weekly|HH:MM
    local when=$1 cal
    case $when in
        daily)  cal="*-*-* 09:00:00" ;;
        weekly) cal="Mon *-*-* 09:00:00" ;;
        [0-2][0-9]:[0-5][0-9]) cal="*-*-* ${when}:00" ;;
        *) die "Расписание: daily | weekly | HH:MM" ;;
    esac
    if ((!DRY)); then
        self_install
        [[ -x $INSTALL_PATH ]] || die "Скрипт должен быть установлен как $INSTALL_PATH (запусти из файла, не из pipe)"
    fi
    put_file /etc/systemd/system/server-safe-check.service 644 <<UNIT_END
[Unit]
Description=server-safe: проверка состояния сервера и алерт в Telegram

[Service]
Type=oneshot
ExecStart=${INSTALL_PATH} check --notify --quiet
Nice=10
UNIT_END
    local c1=$CHANGED
    put_file /etc/systemd/system/server-safe-check.timer 644 <<UNIT_END
[Unit]
Description=server-safe: периодическая проверка

[Timer]
OnCalendar=${cal}
RandomizedDelaySec=15m
Persistent=true

[Install]
WantedBy=timers.target
UNIT_END
    if ((CHANGED || c1)); then
        run systemctl daemon-reload
        runq systemctl enable --now server-safe-check.timer
        ok "Периодическая проверка включена (${when}); алерт приходит только при изменении набора проблем"
    else
        skip "Периодическая проверка"
    fi
    if [[ ! -f $TG_ENV ]]; then warn "Telegram не настроен — алерты будут только в журнале: journalctl -u server-safe-check"; fi
}
cmd_schedule() {
    local action=${ARGS[0]:-status} ts
    case $action in
        on)  schedule_on "${ARGS[1]:-daily}" ;;
        off)
            systemctl disable --now server-safe-check.timer >/dev/null 2>&1 || true
            rm -f /etc/systemd/system/server-safe-check.timer /etc/systemd/system/server-safe-check.service
            systemctl daemon-reload; ok "Периодическая проверка выключена" ;;
        status)
            if systemctl is-enabled --quiet server-safe-check.timer 2>/dev/null; then
                systemctl list-timers server-safe-check.timer --no-pager
                if [[ -f $STATE_DIR/last-check ]]; then
                    ts=$(sed -n 's/^ts=//p' "$STATE_DIR/last-check")
                    printf 'Последний алерт: %s\n' "$(date -d "@${ts:-0}" '+%F %T' 2>/dev/null)"
                fi
            else info "Периодическая проверка не включена (server-safe schedule on daily)"; fi ;;
        *)   die "Использование: server-safe schedule on [daily|weekly|HH:MM] | off | status" ;;
    esac
}
step_check_schedule() {
    if [[ $CHECK_SCHEDULE == off ]]; then return 0; fi
    step "Периодическая проверка"
    schedule_on "$CHECK_SCHEDULE"
}

# ---------- точка входа ----------
main() {
    local cmd=setup
    if [[ -n ${1:-} && ${1:0:1} != - ]]; then cmd=$1; shift; fi
    case $cmd in
        help) usage; exit 0 ;;
        version) echo "server-safe v${PROG_VERSION}"; exit 0 ;;
    esac
    parse_opts "$@"
    ((EUID == 0)) || die "Запусти от root: sudo bash $0"
    command -v apt-get >/dev/null || die "Нужен Debian/Ubuntu (apt-get не найден)"
    command -v systemctl >/dev/null || die "Нужен systemd"
    mkdir -p "$(dirname "$LOCK_FILE")"
    exec 9>"$LOCK_FILE"
    flock -n 9 || die "Уже запущен другой экземпляр server-safe"
    detect_env
    load_conf "$SCRIPT_DIR/server-safe.defaults"
    load_conf "$CONF_DIR/defaults.conf"
    load_conf "$CONF_FILE"

    case $cmd in
        setup)         cmd_setup ;;
        audit|status)  cmd_audit ;;
        add-key)       cmd_add_key ;;
        allow)         cmd_allow ;;
        deny)          cmd_deny ;;
        unban)         cmd_unban ;;
        tg-test)       cmd_tg_test ;;
        check)         cmd_check ;;
        schedule)      cmd_schedule ;;
        confirm)       cmd_confirm ;;
        rollback-ssh)  rollback_ssh ;;
        uninstall)     cmd_uninstall ;;
        self-install)  self_install ;;
        *)             die "Неизвестная команда: $cmd (см. --help)" ;;
    esac
}

if [[ ${BASH_SOURCE[0]} == "$0" ]]; then main "$@"; fi
