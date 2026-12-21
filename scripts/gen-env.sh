#!/bin/sh
# Gera deploy/compose/.env a partir do .env.example, preenchendo os campos vazios com
# valores aleatórios. Num .env que já existe, só acrescenta as variáveis que faltam.
set -eu
dir=$(dirname "$0")/../deploy/compose
rand() { LC_ALL=C tr -dc 'A-Za-z0-9' </dev/urandom | head -c 32; }
# .env já existe: só acrescenta as variáveis novas do .env.example (fases seguintes), sem
# mexer nas que já estão lá.
if [ -f "$dir/.env" ]; then
  added=""
  while IFS= read -r line; do
    case "$line" in \#*|"") continue ;; esac
    key=${line%%=*}
    grep -q "^$key=" "$dir/.env" && continue
    case "$line" in
      OPENAI_API_KEY=*) printf '%s\n' "$line" >> "$dir/.env" ;;
      *=) printf '%s%s\n' "$line" "$(rand)" >> "$dir/.env" ;;
      *) printf '%s\n' "$line" >> "$dir/.env" ;;
    esac
    added="$added $key"
  done < "$dir/.env.example"
  [ -n "$added" ] && echo "variáveis novas acrescentadas ao .env:$added"
  exit 0
fi
while IFS= read -r line; do
  case "$line" in
    OPENAI_API_KEY=*|\#*|"") printf '%s\n' "$line" ;;
    *=) printf '%s%s\n' "$line" "$(rand)" ;;
    *) printf '%s\n' "$line" ;;
  esac
done < "$dir/.env.example" > "$dir/.env"
chmod 600 "$dir/.env"
echo "gerado $dir/.env"
