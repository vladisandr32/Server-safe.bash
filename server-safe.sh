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
    if command -v nft >/dev/null 2>&1 && [[ -n $(nft list tables 2>/dev/null) ]]; then row info "nftables" "есть таблицы: $(nft list tables 2>/dev/null | awk '{print $3}' | paste -sd'