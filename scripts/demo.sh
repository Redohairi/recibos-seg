#!/bin/sh
# Roda os quatro módulos em sequência e deixa tudo em evidencias/ e captures/.
set -e
d=$(dirname "$0")
for m in m1 m2 m3 m4; do sh "$d/$m.sh"; done
echo "\nEvidências em evidencias/, capturas em captures/, logs em logs/"
