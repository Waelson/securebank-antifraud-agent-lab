#!/bin/sh
# Gera deploy/compose/.env a partir do .env.example, preenchendo os campos vazios com
# valores aleatórios. Não sobrescreve um .env existente.
set -eu
dir=$(dirname "$0")/../deploy/compose
[ -f "$dir/.env" ] && { echo ".env já existe em $dir"; exit 0; }
rand() { LC_ALL=C tr -dc 'A-Za-z0-9' </dev/urandom | head -c 32; }
while IFS= read -r line; do
  case "$line" in
    OPENAI_API_KEY=*|\#*|"") printf '%s\n' "$line" ;;
    *=) printf '%s%s\n' "$line" "$(rand)" ;;
    *) printf '%s\n' "$line" ;;
  esac
done < "$dir/.env.example" > "$dir/.env"
chmod 600 "$dir/.env"
echo "gerado $dir/.env"
