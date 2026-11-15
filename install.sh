#!/bin/sh
# NetProbe 1-Click Installer for Linux Terminal (Builds directly from source)
set -e

echo "=== Instalacja NetProbe na Terminalu / Linux ==="

# 1. Build from source if go is installed, otherwise verify binary
mkdir -p /opt/netprobe/data
if command -v go >/dev/null 2>&1; then
  echo "-> Kompilacja ze źródeł..."
  CGO_ENABLED=0 go build -ldflags="-s -w" -o /opt/netprobe/netprobe ./cmd/netprobe
else
  echo "Brak kompilatora go w systemie. Użyj Dockera: docker compose up -d --build"
  exit 1
fi

chmod +x /opt/netprobe/netprobe

# 2. Install diagnostic tools if apt is available
if command -v apt-get >/dev/null 2>&1; then
  echo "-> Sprawdzanie pakietów diagnostycznych mtr-tiny i iputils-ping..."
  apt-get update -qq && apt-get install -y -qq mtr-tiny iputils-ping >/dev/null 2>&1 || true
fi

# 3. Setup Systemd Service
echo "-> Konfiguracja usługi systemd (netprobe.service)..."
cp netprobe.service /etc/systemd/system/netprobe.service
systemctl daemon-reload
systemctl enable netprobe
systemctl restart netprobe

IP=$(hostname -I | awk '{print $1}')
echo ""
echo "=========================================================="
echo "SUKCES! NetProbe został skompilowany i uruchomiony w tle."
echo "Panel webowy dostępny pod adresem:"
echo "👉 http://${IP}:44555  (lub http://localhost:44555)"
echo "=========================================================="
