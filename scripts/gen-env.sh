#!/bin/sh
# Gera deploy/compose/.env a partir do .env.example, preenchendo os campos vazios com
# valores aleatórios. Num .env que já existe, só acrescenta as variáveis que faltam.
set -eu
dir=$(dirname "$0")/../deploy/compose
rand() { LC_ALL=C tr -dc 'A-Za-z0-9' </dev/urandom | head -c 32; }
hex() { LC_ALL=C tr -dc 'a-f0-9' </dev/urandom | head -c 64; }
# Uma linha do .env.example -> linha do .env: vazio vira aleatório (64 hex se a chave termina
# em _HEX), prefixo terminado em "-" (pk-lf-, sk-lf-) ganha o aleatório depois dele.
fill() {
  case "$1" in
    OPENAI_API_KEY=*|\#*|"") printf '%s\n' "$1" ;;
    *_HEX=) printf '%s%s\n' "$1" "$(hex)" ;;
    *=) printf '%s%s\n' "$1" "$(rand)" ;;
    *=*-) printf '%s%s\n' "$1" "$(rand)" ;;
    *) printf '%s\n' "$1" ;;
  esac
}
# .env já existe: só acrescenta as variáveis novas do .env.example (fases seguintes), sem
# mexer nas que já estão lá.
if [ -f "$dir/.env" ]; then
  added=""
  while IFS= read -r line; do
    case "$line" in \#*|"") continue ;; esac
    key=${line%%=*}
    grep -q "^$key=" "$dir/.env" && continue
    fill "$line" >> "$dir/.env"
    added="$added $key"
  done < "$dir/.env.example"
  [ -n "$added" ] && echo "variáveis novas acrescentadas ao .env:$added"
  exit 0
fi
while IFS= read -r line; do
  fill "$line"
done < "$dir/.env.example" > "$dir/.env"
chmod 600 "$dir/.env"
echo "gerado $dir/.env"
