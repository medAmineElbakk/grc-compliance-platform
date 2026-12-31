#!/usr/bin/env bash
# Collecteur de preuves Linux (lecture seule) pour la plateforme GRC.
#
# Usage : sudo ./collect_linux_evidence.sh > srv-web01.json
# Puis copier le fichier dans config/evidence/ et le déclarer dans l'inventaire.
#
# Le script ne modifie rien sur le système. Exécuté sans root, certaines
# vérifications (shadow, sshd -T) sont omises : les contrôles concernés
# apparaîtront alors en NOT_EVALUATED, jamais en NON_COMPLIANT.

set -u
export LC_ALL=C

json_str() { printf '"%s"' "$(printf '%s' "$1" | sed 's/\\/\\\\/g; s/"/\\"/g')"; }
json_bool() { if [ "$1" = "1" ]; then printf 'true'; else printf 'false'; fi; }
have() { command -v "$1" >/dev/null 2>&1; }
is_root() { [ "$(id -u)" -eq 0 ]; }

fields=()
add() { fields+=("\"$1\": $2"); }

# --- Système ------------------------------------------------------------------
. /etc/os-release 2>/dev/null || true
os_id="${ID:-unknown}"; os_ver="${VERSION_ID:-unknown}"
eol=""
case "$os_id:$os_ver" in
  ubuntu:14.04|ubuntu:16.04|ubuntu:18.04|ubuntu:20.04) eol=1 ;;
  ubuntu:22.04|ubuntu:24.04|ubuntu:26.04) eol=0 ;;
  debian:8|debian:9|debian:10) eol=1 ;;
  debian:11|debian:12|debian:13) eol=0 ;;
  centos:*) eol=1 ;;
  rhel:6*|rhel:7*) eol=1 ;;
  rhel:8*|rhel:9*|rhel:10*|rocky:8*|rocky:9*|almalinux:8*|almalinux:9*) eol=0 ;;
esac
os_json="{\"name\": $(json_str "${NAME:-unknown}"), \"version\": $(json_str "$os_ver")"
[ -n "$eol" ] && os_json="$os_json, \"eol\": $(json_bool "$eol")"
add os "$os_json}"
add hostname "$(json_str "$(hostname)")"

# --- Mises à jour -------------------------------------------------------------
pending=""
if have apt-get; then
  pending=$(apt-get -s upgrade 2>/dev/null | grep -c '^Inst.*-security' || true)
elif have dnf; then
  pending=$(dnf -q updateinfo list --security 2>/dev/null | grep -c . || true)
elif have yum; then
  pending=$(yum -q updateinfo list security 2>/dev/null | grep -c . || true)
fi
last_days=""
for f in /var/log/dpkg.log /var/log/dnf.rpm.log /var/log/yum.log; do
  if [ -f "$f" ]; then
    last_days=$(( ( $(date +%s) - $(stat -c %Y "$f") ) / 86400 )); break
  fi
done
upd="{"
[ -n "$pending" ] && upd="$upd\"security_pending\": $pending"
[ -n "$last_days" ] && upd="$upd${pending:+, }\"last_update_days\": $last_days"
add updates "$upd}"

# --- SSH ----------------------------------------------------------------------
ssh_conf=""
if is_root && have sshd; then
  ssh_conf=$(sshd -T 2>/dev/null)
elif [ -r /etc/ssh/sshd_config ]; then
  ssh_conf=$(grep -Ei '^\s*(permitrootlogin|passwordauthentication)\s' /etc/ssh/sshd_config | tr 'A-Z' 'a-z')
fi
if [ -n "$ssh_conf" ]; then
  prl=$(printf '%s\n' "$ssh_conf" | awk 'tolower($1)=="permitrootlogin"{print tolower($2); exit}')
  pwa=$(printf '%s\n' "$ssh_conf" | awk 'tolower($1)=="passwordauthentication"{print tolower($2); exit}')
  ssh_json="{"
  [ -n "$prl" ] && ssh_json="$ssh_json\"permit_root_login\": $(json_str "$prl")"
  if [ -n "$pwa" ]; then
    [ -n "$prl" ] && ssh_json="$ssh_json, "
    ssh_json="$ssh_json\"password_authentication\": $(json_bool "$([ "$pwa" = yes ] && echo 1 || echo 0)")"
  fi
  add ssh "$ssh_json}"
fi

# --- Pare-feu local -----------------------------------------------------------
fw=0; fw_tool="none"
if have ufw && ufw status 2>/dev/null | grep -q 'Status: active'; then fw=1; fw_tool=ufw
elif have firewall-cmd && firewall-cmd --state 2>/dev/null | grep -q running; then fw=1; fw_tool=firewalld
elif have nft && [ "$(nft list ruleset 2>/dev/null | grep -c 'chain')" -gt 0 ]; then fw=1; fw_tool=nftables
fi
add firewall "{\"enabled\": $(json_bool $fw), \"tool\": $(json_str "$fw_tool")}"

# --- Journalisation et heure ---------------------------------------------------
auditd=0; systemctl is-active --quiet auditd 2>/dev/null && auditd=1
add auditd "{\"enabled\": $(json_bool $auditd)}"
ntp=0
if [ "$(timedatectl show -p NTPSynchronized --value 2>/dev/null)" = "yes" ] \
   || systemctl is-active --quiet chronyd 2>/dev/null || systemctl is-active --quiet chrony 2>/dev/null; then ntp=1; fi
add time_sync "{\"enabled\": $(json_bool $ntp)}"

# --- Comptes ------------------------------------------------------------------
uid0=$(awk -F: '$3==0{printf "%s\"%s\"", (n++?", ":""), $1}' /etc/passwd)
users="{\"uid0_accounts\": [$uid0]"
if is_root && [ -r /etc/shadow ]; then
  empty=$(awk -F: '$2==""{c++} END{print c+0}' /etc/shadow)
  users="$users, \"empty_password_accounts\": $empty"
fi
add users "$users}"

# --- Chiffrement --------------------------------------------------------------
crypt=0; lsblk -rno TYPE 2>/dev/null | grep -q '^crypt$' && crypt=1
add disk_encryption "$(json_bool $crypt)"

# --- Sortie -------------------------------------------------------------------
add _meta "{\"collector\": \"collect_linux_evidence.sh\", \"collected_at\": \"$(date -u +%Y-%m-%dT%H:%M:%SZ)\", \"as_root\": $(json_bool "$(is_root && echo 1 || echo 0)")}"
printf '{\n'
for i in "${!fields[@]}"; do
  sep=","; [ "$i" -eq $(( ${#fields[@]} - 1 )) ] && sep=""
  printf '  %s%s\n' "${fields[$i]}" "$sep"
done
printf '}\n'
