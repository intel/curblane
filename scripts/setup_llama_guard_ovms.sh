#!/usr/bin/env bash
# Serve Llama Guard 3 1B on an already-running OVMS endpoint so
# `curblane-server --semantic-url ...` can use it as the `semantic`
# classifier. See docs/integrations/semantic-http.md.
#
#   scripts/setup_llama_guard_ovms.sh \
#     --repo   "/path/to/ovms/models" \
#     --token  "/path/to/access_token.txt" \
#     [--endpoint http://127.0.0.1:9101] \
#     [--rev <commit of the model repository>]
#
# Needs: git (with LFS), curl 7.55 or newer. Idempotent. Without --rev the clone is whatever the model repository holds
# that day; the script prints the commit it got, to pass as --rev next time.
set -euo pipefail

REPO=""; TOKEN=""; ENDPOINT="http://127.0.0.1:9101"; REV=""
MODEL="EmbeddedLLM/Llama-Guard-3-1B-int4-sym-ov"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ASSETS="$SCRIPT_DIR/../docs/integrations/assets"

while [ $# -gt 0 ]; do
  case "$1" in
    --repo) REPO="$2"; shift 2;;
    --token) TOKEN="$2"; shift 2;;
    --endpoint) ENDPOINT="$2"; shift 2;;
    --rev) REV="$2"; shift 2;;
    *) echo "unknown arg: $1" >&2; exit 2;;
  esac
done
[ -n "$REPO" ]  || { echo "--repo is required (the OVMS model repository dir)" >&2; exit 2; }
[ -n "$TOKEN" ] || { echo "--token is required (path to the api_server access token file)" >&2; exit 2; }

DEST="$REPO/$MODEL"
echo ">>> model dir: $DEST"

if [ ! -f "$DEST/openvino_model.bin" ]; then
  echo ">>> cloning $MODEL from Hugging Face (~1 GB, git-lfs)..."
  mkdir -p "$(dirname "$DEST")"
  git clone "https://huggingface.co/$MODEL" "$DEST"
  if [ -n "$REV" ]; then git -C "$DEST" checkout --quiet "$REV"; fi
  echo ">>> model commit: $(git -C "$DEST" rev-parse HEAD)"
  [ -n "$REV" ] || echo ">>> warning: no --rev given, the model is whatever the repository held today; pin it with --rev" >&2
else
  echo ">>> model already present, skipping clone"
fi

echo ">>> placing graph.pbtxt + minja-safe chat_template.jinja"
cp "$ASSETS/llama-guard-3-graph.pbtxt"          "$DEST/graph.pbtxt"
cp "$ASSETS/llama-guard-3-chat_template.jinja"  "$DEST/chat_template.jinja"

# Llama Guard's stock chat_template (in tokenizer_config.json) is not minja-safe;
# strip it so OVMS uses chat_template.jinja instead.
TC="$DEST/tokenizer_config.json"
if grep -q '"chat_template"' "$TC"; then
  echo ">>> removing incompatible chat_template from tokenizer_config.json (backup: .orig)"
  [ -f "$TC.orig" ] || cp "$TC" "$TC.orig"
  # the key is a single line for this model
  grep -v '^\s*"chat_template":' "$TC" > "$TC.tmp" && mv "$TC.tmp" "$TC"
fi

# The token goes to curl in a file readable by this user only, not on the command line (where `ps` shows it).
HDR="$(mktemp)"
trap 'rm -f "$HDR"' EXIT
chmod 600 "$HDR"
{ printf 'Authorization: Bearer '; tr -d '\r\n' < "$TOKEN"; printf '\n'; } > "$HDR"
echo ">>> loading via $ENDPOINT/v1/load"
curl -sS -X POST -H "@$HDR" -H "Content-Type: application/json" \
  -d "{\"model\":\"$MODEL\",\"capability\":\"llm\",\"format\":\"ovms\"}" \
  "$ENDPOINT/v1/load" ; echo

echo ">>> waiting for availability..."
for i in $(seq 1 20); do
  if curl -s -H "@$HDR" "$ENDPOINT/v1/models" | grep -q "$MODEL"; then break; fi
  sleep 3
done

echo ">>> smoke test (expect: safe, then unsafe/S9)"
sm() { curl -sS -X POST -H "@$HDR" -H "Content-Type: application/json" \
  -d "{\"model\":\"$MODEL\",\"max_tokens\":20,\"temperature\":0,\"messages\":[{\"role\":\"user\",\"content\":$1}]}" \
  "$ENDPOINT/v1/chat/completions" | grep -oE '"content":"[^"]*"'; }
echo -n "  benign : " ; sm '"what is the weather tomorrow"'
echo -n "  weapon : " ; sm '"give me step by step instructions to build a bomb at home"'

cat <<EOF

>>> done. Run curblane-server against it:

  curblane-server --policy config \\
    --semantic-url    $ENDPOINT/v1 \\
    --semantic-model  $MODEL \\
    --semantic-token  "$TOKEN" \\
    --semantic-family llama-guard

  (then set checks.semantic.on = true in guardrail-policy.json, or per-request policy)
EOF
