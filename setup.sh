#!/usr/bin/env bash
# RSR Skill — one-time API key setup
# Usage: bash setup.sh

set -e

CYAN='\033[0;36m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
RED='\033[0;31m'
NC='\033[0m'

echo ""
echo -e "${CYAN}╔══════════════════════════════════════════════╗${NC}"
echo -e "${CYAN}║  RSR Skill — Cyfrin Solodit API Key Setup   ║${NC}"
echo -e "${CYAN}╚══════════════════════════════════════════════╝${NC}"
echo ""

# ── Check if already set ────────────────────────────────────────────
if [ -n "$CYFRIN_API_KEY" ]; then
  echo -e "${GREEN}✓ CYFRIN_API_KEY is already set in this session.${NC}"
  echo -e "  Value: ${CYFRIN_API_KEY:0:8}... (truncated for safety)"
  echo ""
  read -p "  Overwrite it? [y/N] " overwrite
  if [[ ! "$overwrite" =~ ^[Yy]$ ]]; then
    echo "  Keeping existing key. You're all set."
    exit 0
  fi
fi

# ── Prompt for key ───────────────────────────────────────────────────
echo -e "${YELLOW}Get your free API key at:${NC}"
echo -e "  https://solodit.cyfrin.io → Profile → API Keys → Generate"
echo ""
read -p "Paste your Cyfrin API key (starts with sk_): " api_key

if [[ -z "$api_key" ]]; then
  echo -e "${RED}✗ No key entered. Aborting.${NC}"
  exit 1
fi

if [[ ! "$api_key" == sk_* ]]; then
  echo -e "${YELLOW}⚠ Key doesn't start with 'sk_' — double-check you copied the full key.${NC}"
  read -p "Continue anyway? [y/N] " cont
  if [[ ! "$cont" =~ ^[Yy]$ ]]; then exit 1; fi
fi

# ── Detect shell profile ──────────────────────────────────────────────
if [ -f "$HOME/.zshrc" ]; then
  PROFILE="$HOME/.zshrc"
elif [ -f "$HOME/.bashrc" ]; then
  PROFILE="$HOME/.bashrc"
elif [ -f "$HOME/.bash_profile" ]; then
  PROFILE="$HOME/.bash_profile"
else
  PROFILE="$HOME/.profile"
fi

# ── Write to profile ──────────────────────────────────────────────────
# Remove any existing CYFRIN_API_KEY line first
if grep -q "CYFRIN_API_KEY" "$PROFILE" 2>/dev/null; then
  sed -i.bak '/CYFRIN_API_KEY/d' "$PROFILE"
fi

echo "" >> "$PROFILE"
echo "# Cyfrin Solodit API key (added by RSR Skill setup)" >> "$PROFILE"
echo "export CYFRIN_API_KEY=\"$api_key\"" >> "$PROFILE"

# ── Set for current session ───────────────────────────────────────────
export CYFRIN_API_KEY="$api_key"

# ── Verify with a quick API call ─────────────────────────────────────
echo ""
echo "Verifying key against the Solodit API..."

STATUS=$(curl -s -o /dev/null -w "%{http_code}" \
  -X POST https://solodit.cyfrin.io/api/v1/solodit/findings \
  -H "Content-Type: application/json" \
  -H "X-Cyfrin-API-Key: $CYFRIN_API_KEY" \
  -d '{"page":1,"pageSize":1,"filters":{"language":["Rust"],"impact":["HIGH"],"reported":true}}')

if [ "$STATUS" = "200" ]; then
  echo -e "${GREEN}✓ API key verified successfully (HTTP 200).${NC}"
else
  echo -e "${YELLOW}⚠ API returned HTTP $STATUS. The key may be invalid or the API is temporarily unavailable.${NC}"
  echo "  You can still use the skill — re-run setup if calls fail."
fi

echo ""
echo -e "${GREEN}✓ Key saved to ${PROFILE}${NC}"
echo -e "${GREEN}✓ Active in this terminal session now.${NC}"
echo ""
echo -e "  To activate in a ${YELLOW}new terminal${NC}, run:"
echo -e "    source ${PROFILE}"
echo ""
echo -e "${CYAN}You're ready. In Claude Code, run:${NC}"
echo -e "  ${GREEN}/rsr path/to/your/program.rs${NC}"
echo ""
