#!/usr/bin/env bash
# =============================================================================
#  axios-supply-chain-patch.sh
#  Mitigatie voor de Axios npm supply chain compromise (Sapphire Sleet)
#  Ref: https://www.microsoft.com/en-us/security/blog/2026/04/01/
#       mitigating-the-axios-npm-supply-chain-compromise/
#
#  Getroffen versies : axios@1.14.1 en axios@0.30.4
#  Schadelijk pakket : plain-crypto-js@4.2.1
#  C2 domein         : sfrclak[.]com  /  142.11.206.73:8000
#  Actor             : Sapphire Sleet (Noord-Korea, ook: BlueNoroff / CryptoCore)
#
#  Gebruik           : sudo bash axios-supply-chain-patch.sh [--dry-run]
#  Vereisten         : bash >=4, node/npm (optioneel), curl/ss (optioneel)
# =============================================================================

set -euo pipefail

# ──────────────────────────────────────────────
#  Kleuren & opmaak
# ──────────────────────────────────────────────
RED='\033[0;31m'; YELLOW='\033[1;33m'; GREEN='\033[0;32m'
CYAN='\033[0;36m'; BOLD='\033[1m'; RESET='\033[0m'

info()    { echo -e "${CYAN}[INFO]${RESET}  $*"; }
warn()    { echo -e "${YELLOW}[WARN]${RESET}  $*"; }
ok()      { echo -e "${GREEN}[OK]${RESET}    $*"; }
alert()   { echo -e "${RED}[ALERT]${RESET} $*"; }
section() { echo -e "\n${BOLD}${CYAN}══════════════════════════════════════════════════${RESET}"; \
            echo -e "${BOLD}${CYAN}  $*${RESET}"; \
            echo -e "${BOLD}${CYAN}══════════════════════════════════════════════════${RESET}"; }

# ──────────────────────────────────────────────
#  Vlag: dry-run (--dry-run → geen bestanden verwijderd)
# ──────────────────────────────────────────────
DRY_RUN=false
[[ "${1:-}" == "--dry-run" ]] && DRY_RUN=true && warn "DRY-RUN modus actief – geen wijzigingen worden doorgevoerd."

remove_file() {
  local f="$1"
  if [[ -e "$f" ]]; then
    alert "Kwaadaardig bestand gevonden: $f"
    if $DRY_RUN; then
      warn "[DRY-RUN] Zou verwijderd worden: $f"
    else
      rm -f "$f" && ok "Verwijderd: $f"
    fi
    FINDINGS=$((FINDINGS + 1))
  fi
}

FINDINGS=0
TIMESTAMP=$(date +"%Y-%m-%dT%H:%M:%S%z")
LOGFILE="/tmp/axios-patch-$(date +%Y%m%d-%H%M%S).log"
exec > >(tee -a "$LOGFILE") 2>&1

echo -e "${BOLD}"
cat << 'BANNER'
 ┌─────────────────────────────────────────────────────────────────┐
 │   Axios npm Supply Chain Compromise – Mitigatiescript           │
 │   Sapphire Sleet / BlueNoroff  •  April 2026                   │
 └─────────────────────────────────────────────────────────────────┘
BANNER
echo -e "${RESET}"
info "Gestart op: $TIMESTAMP"
info "Logbestand: $LOGFILE"

# ══════════════════════════════════════════════════════════════════
section "STAP 1 – IoC-bestanden detecteren en verwijderen"
# ══════════════════════════════════════════════════════════════════

OS_TYPE="$(uname -s)"
info "Gedetecteerd platform: $OS_TYPE"

# ── Windows (via WSL of Cygwin) ──────────────────────────────────
if [[ "$OS_TYPE" == "Linux" ]] && grep -qi microsoft /proc/version 2>/dev/null; then
  info "Windows-subsysteem (WSL) gedetecteerd – Windows IoC's worden ook gecontroleerd."
  WIN_TEMP="${TEMP:-/mnt/c/Windows/Temp}"
  WIN_PROGDATA="${PROGRAMDATA:-/mnt/c/ProgramData}"

  remove_file "${WIN_TEMP}/6202033.vbs"
  remove_file "${WIN_TEMP}/6202033.ps1"
  remove_file "${WIN_PROGDATA}/system.bat"
  remove_file "${WIN_PROGDATA}/wt.exe"

  # Registry persistentie-sleutel (Windows run key)
  REG_KEY='HKCU\Software\Microsoft\Windows\CurrentVersion\Run'
  REG_VALUE='MicrosoftUpdate'
  if command -v reg.exe &>/dev/null; then
    if reg.exe query "$REG_KEY" /v "$REG_VALUE" &>/dev/null; then
      alert "Registry-persistentiesleutel gevonden: $REG_KEY\\$REG_VALUE"
      if ! $DRY_RUN; then
        reg.exe delete "$REG_KEY" /v "$REG_VALUE" /f && ok "Registry-sleutel verwijderd."
      else
        warn "[DRY-RUN] Zou verwijderd worden: $REG_KEY\\$REG_VALUE"
      fi
      FINDINGS=$((FINDINGS + 1))
    else
      ok "Geen verdachte registry Run-sleutel gevonden."
    fi
  else
    warn "reg.exe niet beschikbaar; controleer handmatig: $REG_KEY\\$REG_VALUE"
  fi
fi

# ── macOS ────────────────────────────────────────────────────────
if [[ "$OS_TYPE" == "Darwin" ]]; then
  remove_file "/Library/Caches/com.apple.act.mond"
fi

# ── Linux / macOS (gedeeld) ──────────────────────────────────────
remove_file "/tmp/ld.py"

# ══════════════════════════════════════════════════════════════════
section "STAP 2 – Kwaadaardige node_modules opsporen"
# ══════════════════════════════════════════════════════════════════

info "Zoeken naar plain-crypto-js en besmette axios-versies in node_modules..."
info "(Dit kan even duren bij grote codebase)"

SEARCH_ROOTS=("$HOME" "/var/www" "/srv" "/opt" "/app" "/workspace")
FOUND_MODULES=()

for ROOT in "${SEARCH_ROOTS[@]}"; do
  [[ -d "$ROOT" ]] || continue
  while IFS= read -r -d '' PKG_JSON; do
    DIR="$(dirname "$PKG_JSON")"
    NAME=$(node -pe "require('$PKG_JSON').name" 2>/dev/null || grep -o '"name":[[:space:]]*"[^"]*"' "$PKG_JSON" | head -1 | cut -d'"' -f4)
    VER=$(node -pe "require('$PKG_JSON').version" 2>/dev/null  || grep -o '"version":[[:space:]]*"[^"]*"' "$PKG_JSON" | head -1 | cut -d'"' -f4)

    if [[ "$NAME" == "plain-crypto-js" && "$VER" == "4.2.1" ]]; then
      alert "Schadelijk pakket gevonden: $DIR  ($NAME@$VER)"
      FOUND_MODULES+=("$DIR")
      FINDINGS=$((FINDINGS + 1))
    fi

    if [[ "$NAME" == "axios" ]] && [[ "$VER" == "1.14.1" || "$VER" == "0.30.4" ]]; then
      alert "Besmet axios gevonden: $DIR  (axios@$VER)"
      FOUND_MODULES+=("$DIR")
      FINDINGS=$((FINDINGS + 1))
    fi
  done < <(find "$ROOT" -name "package.json" -path "*/node_modules/*" -not -path "*/node_modules/*/node_modules/*" -print0 2>/dev/null)
done

if [[ ${#FOUND_MODULES[@]} -gt 0 ]]; then
  echo ""
  warn "De volgende mappen worden verwijderd:"
  for MOD in "${FOUND_MODULES[@]}"; do
    echo "  → $MOD"
    if ! $DRY_RUN; then
      rm -rf "$MOD" && ok "Verwijderd: $MOD"
    fi
  done
else
  ok "Geen schadelijke node_modules gevonden in de doorzochte paden."
fi

# ══════════════════════════════════════════════════════════════════
section "STAP 3 – npm-cache leegmaken"
# ══════════════════════════════════════════════════════════════════

if command -v npm &>/dev/null; then
  if ! $DRY_RUN; then
    info "npm cache opruimen..."
    npm cache clean --force && ok "npm cache geleegd."
  else
    warn "[DRY-RUN] Zou uitvoeren: npm cache clean --force"
  fi
else
  warn "npm niet gevonden – sla npm cache clean over."
fi

# ══════════════════════════════════════════════════════════════════
section "STAP 4 – Actieve netwerkaansluitingen naar C2 controleren"
# ══════════════════════════════════════════════════════════════════

C2_IP="142.11.206.73"
C2_DOMAIN="sfrclak.com"
C2_PORT="8000"

info "Controleren op actieve verbindingen naar $C2_IP / $C2_DOMAIN poort $C2_PORT..."

if command -v ss &>/dev/null; then
  ACTIVE=$(ss -tnp 2>/dev/null | grep -E "$C2_IP|$C2_DOMAIN" || true)
elif command -v netstat &>/dev/null; then
  ACTIVE=$(netstat -tnp 2>/dev/null | grep -E "$C2_IP|$C2_DOMAIN" || true)
else
  ACTIVE=""
  warn "ss/netstat niet beschikbaar – handmatig controleren."
fi

if [[ -n "$ACTIVE" ]]; then
  alert "ACTIEVE C2-verbinding gedetecteerd!"
  echo "$ACTIVE"
  FINDINGS=$((FINDINGS + 1))
else
  ok "Geen actieve C2-verbindingen gevonden."
fi

# ── DNS-blokkade via /etc/hosts ──────────────────────────────────
HOSTS_FILE="/etc/hosts"
if ! grep -q "$C2_DOMAIN" "$HOSTS_FILE" 2>/dev/null; then
  if ! $DRY_RUN; then
    if [[ -w "$HOSTS_FILE" ]]; then
      echo "0.0.0.0   $C2_DOMAIN  # Geblokkeerd: Axios supply chain IoC (Sapphire Sleet)" >> "$HOSTS_FILE"
      echo "0.0.0.0   www.$C2_DOMAIN  # Geblokkeerd: Axios supply chain IoC" >> "$HOSTS_FILE"
      ok "$C2_DOMAIN geblokkeerd via /etc/hosts."
    else
      warn "Geen schrijfrechten op $HOSTS_FILE – voer het script uit als root."
    fi
  else
    warn "[DRY-RUN] Zou toevoegen aan /etc/hosts: 0.0.0.0 $C2_DOMAIN"
  fi
else
  ok "$C2_DOMAIN was al geblokkeerd in /etc/hosts."
fi

# ── Optioneel: iptables-regel ────────────────────────────────────
if command -v iptables &>/dev/null && ! $DRY_RUN; then
  iptables -C OUTPUT -d "$C2_IP" -j DROP 2>/dev/null || \
    (iptables -A OUTPUT -d "$C2_IP" -j DROP && ok "iptables-regel toegevoegd: blokkeer $C2_IP.")
fi

# ══════════════════════════════════════════════════════════════════
section "STAP 5 – SHA-256-hashes controleren"
# ══════════════════════════════════════════════════════════════════

declare -A KNOWN_HASHES=(
  ["92ff08773995ebc8d55ec4b8e1a225d0d1e51efa4ef88b8849d0071230c9645a"]="macOS RAT (com.apple.act.mond)"
  ["ed8560c1ac7ceb6983ba995124d5917dc1a00288912387a6389296637d5f815c"]="Windows PS1 payload (6202033.ps1)"
  ["617b67a8e1210e4fc87c92d1d1da45a2f311c08d26e89b12307cf583c900d101"]="Windows PS1 payload variant"
  ["f7d335205b8d7b20208fb3ef93ee6dc817905dc3ae0c10a0b164f4e7d07121cd"]="Windows system.bat"
  ["fcb81618bb15edfdedfb638b4c08a2af9cac9ecfa551af135a8402bf980375cf"]="Linux Python loader (ld.py)"
)

SCAN_PATHS=("/tmp" "$HOME/Downloads" "/Library/Caches" "/var/tmp")
HASH_CMD=""
command -v sha256sum &>/dev/null && HASH_CMD="sha256sum"
command -v shasum    &>/dev/null && [[ -z "$HASH_CMD" ]] && HASH_CMD="shasum -a 256"

if [[ -n "$HASH_CMD" ]]; then
  info "Bestandshashes vergelijken met bekende IoC-hashes..."
  for SCAN_PATH in "${SCAN_PATHS[@]}"; do
    [[ -d "$SCAN_PATH" ]] || continue
    while IFS= read -r -d '' FILE; do
      HASH=$($HASH_CMD "$FILE" 2>/dev/null | awk '{print $1}')
      if [[ -v "KNOWN_HASHES[$HASH]" ]]; then
        alert "IoC-hash gevonden! Bestand: $FILE"
        alert "  Hash : $HASH"
        alert "  Type : ${KNOWN_HASHES[$HASH]}"
        remove_file "$FILE"
      fi
    done < <(find "$SCAN_PATH" -maxdepth 3 -type f -print0 2>/dev/null)
  done
  ok "Hash-scan voltooid."
else
  warn "sha256sum/shasum niet beschikbaar – hash-controle overgeslagen."
fi

# ══════════════════════════════════════════════════════════════════
section "STAP 6 – Axios downgraden naar veilige versie"
# ══════════════════════════════════════════════════════════════════

if command -v npm &>/dev/null; then
  CURRENT_AXIOS=$(npm list axios --depth=0 2>/dev/null | grep axios | grep -oP '\d+\.\d+\.\d+' | head -1 || true)

  if [[ -n "$CURRENT_AXIOS" ]]; then
    if [[ "$CURRENT_AXIOS" == "1.14.1" || "$CURRENT_AXIOS" == "0.30.4" ]]; then
      alert "Besmet axios@$CURRENT_AXIOS gevonden in huidige map!"
      if [[ "$CURRENT_AXIOS" == "1.14.1" ]]; then SAFE_VER="1.14.0"; else SAFE_VER="0.30.3"; fi

      if ! $DRY_RUN; then
        info "Downgraden naar axios@$SAFE_VER..."
        npm install "axios@$SAFE_VER" --save-exact && ok "axios@$SAFE_VER geïnstalleerd."
      else
        warn "[DRY-RUN] Zou uitvoeren: npm install axios@$SAFE_VER --save-exact"
      fi
      FINDINGS=$((FINDINGS + 1))
    else
      ok "Huidige axios-versie ($CURRENT_AXIOS) is niet besmet."
    fi
  else
    info "Geen axios in huidige map gevonden."
  fi
fi

# ══════════════════════════════════════════════════════════════════
section "STAP 7 – package.json hardening (verwijder ^ en ~)"
# ══════════════════════════════════════════════════════════════════

PKG_FILE="$(pwd)/package.json"
if [[ -f "$PKG_FILE" ]]; then
  if grep -qE '"axios": *"[\^~]' "$PKG_FILE"; then
    warn "Flexibele axios-versie (^ of ~) gevonden in $PKG_FILE"
    if ! $DRY_RUN; then
      cp "$PKG_FILE" "${PKG_FILE}.bak"
      # Vervang ^1.14.x en ~0.30.x door vastgepinde veilige versies
      sed -i 's/"axios": *"[\^~][^"]*"/"axios": "1.14.0"/g' "$PKG_FILE"
      ok "axios-versie vastgepind op 1.14.0 in package.json (backup: ${PKG_FILE}.bak)"
    else
      warn "[DRY-RUN] Zou ^ en ~ voor axios vastpinnen in $PKG_FILE"
    fi
  else
    ok "package.json bevat geen flexibele axios-versie."
  fi
fi

# ══════════════════════════════════════════════════════════════════
section "STAP 8 – npm postinstall scripts uitschakelen"
# ══════════════════════════════════════════════════════════════════

if command -v npm &>/dev/null; then
  IGNORE_SCRIPTS=$(npm config get ignore-scripts 2>/dev/null || echo "false")
  if [[ "$IGNORE_SCRIPTS" != "true" ]]; then
    if ! $DRY_RUN; then
      npm config set ignore-scripts true && ok "npm ignore-scripts=true ingesteld (postinstall hooks geblokkeerd)."
    else
      warn "[DRY-RUN] Zou uitvoeren: npm config set ignore-scripts true"
    fi
  else
    ok "npm ignore-scripts was al ingesteld op true."
  fi
fi

# ══════════════════════════════════════════════════════════════════
section "STAP 9 – Logboekonderzoek op C2-aansluitingen"
# ══════════════════════════════════════════════════════════════════

LOG_PATHS=(
  "/var/log/syslog"
  "/var/log/messages"
  "/var/log/auth.log"
  "/var/log/nginx/access.log"
  "/var/log/apache2/access.log"
)

info "Zoeken in logbestanden naar C2-referenties..."
for LOG in "${LOG_PATHS[@]}"; do
  [[ -r "$LOG" ]] || continue
  HITS=$(grep -iE "sfrclak\.com|142\.11\.206\.73|plain-crypto-js|6202033|ld\.py|com\.apple\.act\.mond" "$LOG" 2>/dev/null || true)
  if [[ -n "$HITS" ]]; then
    alert "Verdachte vermeldingen in $LOG:"
    echo "$HITS" | head -20
    FINDINGS=$((FINDINGS + 1))
  fi
done
ok "Logboekonderzoek voltooid."

# ══════════════════════════════════════════════════════════════════
section "STAP 10 – Samenvatting & aanbevelingen"
# ══════════════════════════════════════════════════════════════════

echo ""
if [[ $FINDINGS -gt 0 ]]; then
  alert "════════════════════════════════════════════════════════"
  alert "  RESULTAAT: $FINDINGS bevinding(en) gedetecteerd!"
  alert "════════════════════════════════════════════════════════"
  echo ""
  echo -e "${RED}${BOLD}Verplichte vervolgstappen:${RESET}"
  echo "  1. Roteer ONMIDDELLIJK alle secrets, API-sleutels, tokens en wachtwoorden"
  echo "     die blootgesteld zijn op de getroffen systemen."
  echo "  2. Controleer CI/CD-pijplijn-logs op npm install met axios@1.14.1 of 0.30.4."
  echo "  3. Isoleer getroffen systemen van productie-omgevingen."
  echo "  4. Meld het incident aan uw CISO / security-team."
  echo "  5. Overweeg SOC-melding als systemen netwerkverbindingen naar $C2_IP maakten."
else
  ok "════════════════════════════════════════════════════════"
  ok "  RESULTAAT: Geen actieve IoC's aangetroffen."
  ok "════════════════════════════════════════════════════════"
fi

echo ""
echo -e "${BOLD}Algemene aanbevelingen (ook als niet besmet):${RESET}"
echo "  • Pin axios exact: \"axios\": \"1.14.0\" (geen ^ of ~)"
echo "  • Voeg overrides toe in package.json om transitive updates te blokkeren"
echo "  • Gebruik npm ci --ignore-scripts in CI/CD-pijplijnen"
echo "  • Blokkeer sfrclak.com / 142.11.206.73:8000 op firewall/proxy-niveau"
echo "  • Schakel Dependabot/Renovate-auto-updates uit voor axios"
echo "  • Controleer regelmatig: npm audit en npm ls plain-crypto-js"
echo ""
echo -e "${BOLD}Veilige axios-versies:${RESET}"
echo "  • axios@1.14.0  (aanbevolen voor 1.x)"
echo "  • axios@0.30.3  (aanbevolen voor 0.30.x)"
echo ""
info "Volledig logbestand: $LOGFILE"
info "Script voltooid op: $(date +"%Y-%m-%dT%H:%M:%S%z")"
