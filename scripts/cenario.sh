#!/bin/sh
# Uso: scripts/cenario.sh <http|https> <aberto|seguro>
. "$(dirname "$0")/lib.sh"
cenario "${1:?http|https}" "${2:?aberto|seguro}"
