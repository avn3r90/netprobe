# NetProbe (`v0.11.11`)

Samohostowana konsola telemetrii i diagnostyki sieciowej (NOC) w Go do ciągłego monitorowania opóźnień (ICMP Ping, SmokePing), stabilności (Jitter, Packet Loss, MOS), przepustowości (Ookla, Cloudflare, Fast.com), tras MTR oraz dostępności DNS/HTTP. Pełna historia zmian znajduje się w [`./CHANGELOG.md`](./CHANGELOG.md).

## Ostatnie zmiany (`v0.11.11` – 2026-12-30)

- **Naprawiony wyciek slotów PID w cgroup v2 (`mtr` → `traceroute`):** na Linuxie domyślnym backendem diagnostyki tras jest teraz `traceroute` (z pełnym obliczaniem `StDev` i logowaniem `stderr`), aby uniknąć wycieku `+1 PID` per wywołanie `mtr`/`mtr-packet` obserwowanego na jądrze `7.3.9-0-lts`. Poprzednie zachowanie można wymusić przez `MTR_BACKEND=mtr`.
- **Utwardzony `docker-compose.yml` i `Dockerfile`:** dodano `init: true` (właściwy PID 1 / reaper procesów), przełączono `healthcheck` na exec-form `["CMD", "curl", "-fsS", "http://127.0.0.1:44555/api/health"]` (bez zbędnego forka `sh`) oraz zwiększono `pids_limit` ze `100` do `256`.

## Podgląd interfejsu

| Konsola główna NOC (topologia, KPI, utrata pakietów, prędkość, MTR) | Analityka opóźnień (SmokePing, percentyle p50/p95/p99, heatmapa) |
| :---: | :---: |
| ![Konsola główna NetProbe](./docs/screenshots/dashboard.png) | ![Analityka opóźnień i heatmapa SmokePing](./docs/screenshots/latency-smokeping.jpg) |

## Szybki start (własny serwer w 5 minut)

Wymagania: Linux (x86_64 lub ARM, np. Raspberry Pi / VPS / homelab) z zainstalowanym **Docker** i **Docker Compose** oraz otwartym portem `44555` (lub własne reverse proxy / Tailscale).

1. **Sklonuj repozytorium i przejdź do katalogu projektu:**
   ```bash
   git clone https://github.com/avn3r90/netprobe.git
   cd netprobe
   ```
2. **Skonfiguruj adres swojego routera w `docker-compose.yml`:**
   W sekcji `environment` ustaw `ROUTER_IP` na adres bramy w Twojej sieci lokalnej (np. `192.168.1.1` lub `192.168.50.1`).
3. **Zbuduj i uruchom kontener:**
   ```bash
   docker compose up -d --build
   ```
4. **Sprawdź działanie serwera:**
   ```bash
   curl -i http://localhost:44555/api/health
   # oczekiwane: HTTP 200
   ```
5. **Otwórz konsolę w przeglądarce:**
   👉 `http://<IP-SERWERA>:44555` (lokalnie: `http://localhost:44555`).

> **Aktualizacja do nowszej wersji:**
> ```bash
> git pull
> docker compose up -d --build
> ```
> Baza SQLite w katalogu `./data` jest zachowywana pomiędzy restartami i aktualizacjami.

## Stack

- **Go** (`net/http` stdlib, wbudowane zasoby webowe przez `embed`, architektura bounded-memory z buforem pierścieniowym i semaforami workerów)
- **SQLite** przez `modernc.org/sqlite` (czyste Go, bez CGO) z trybem WAL, retencją 14 dni oraz automatycznym `VACUUM` i `wal_checkpoint(TRUNCATE)`
- **Diagnostyka sieciowa**: `pro-bing` (ICMP), `showwin/speedtest-go` (Ookla) + natywne testy Cloudflare Edge / Netflix Fast.com, systemowe `mtr` / `traceroute`, `Traffic Guard` (`/proc/net/dev` na Linuxie / `GetIfTable2Ex` na Windows)
- **Raporty PDF**: `jung-kurt/gofpdf` (eksport pełnych audytów technicznych 3x, historii 14-dniowej oraz rejestrów zdarzeń)
- **Frontend**: Vanilla JS + CSS + `Chart.js` (tryb Multi-Ping oraz SmokePing z heatmapą rozkładu opóźnień)
- **Docker**: wieloetapowy build statycznej binarki (`CGO_ENABLED=0`) na bazie `alpine:latest` z limitami zasobów (`mem_limit: 1g`, `GOMEMLIMIT=512MiB`, `pids_limit: 256`) i wątkiem nadzorczym cgroups Watchdog

## Struktura projektu

```text
.
├── cmd/netprobe/          # Punkt wejścia aplikacji i konfiguracja GOMEMLIMIT
├── internal/
│   ├── config/            # Ładowanie zmiennych środowiskowych i interwałów
│   ├── db/                # SQLite (WAL, migracje, downsampling, retencja, VACUUM)
│   ├── geo/               # Detekcja publicznego IP, ISP i geolokalizacji
│   ├── monitor/           # Silnik pomiarowy (Ping, DNS, HTTP, MTR, Speedtest, Bufferbloat, Traffic Guard)
│   ├── pdf/               # Generator raportów PDF (audyt zbiorczy, historia 14 dni, rejestr zdarzeń)
│   ├── system/            # Wątek nadzorczy RAM (Watchdog cgroup v1/v2 + load-shedding)
│   └── web/               # Serwer HTTP, API REST oraz embedowany interfejs WWW (static/)
├── Dockerfile             # Wieloetapowy build statycznej binarki na Alpine Linux
├── docker-compose.yml     # Konfiguracja kontenera z limitami RAM, healthcheckiem i CAP_NET_RAW
├── install.sh             # Skrypt instalacji natywnej na Linuxie (systemd)
└── netprobe.service       # Jednostka systemd dla instalacji natywnej
```

## Główne możliwości

- **Ciągły monitoring wielopunktowy:** Ping ICMP, Jitter, Packet Loss, dostępność HTTP/HTTPS oraz porównanie resolverów DNS (System, `8.8.8.8`, `9.9.9.9`, `208.67.222.222`, `94.140.14.14`).
- **Wizualizacja SmokePing i Heatmapa:** Tryb mediany `p50` z chmurą rozrzutu (`Min..P95..Max`) oraz podziałem próbek na 5 koszyków opóźnień.
- **Wielosilnikowy Speedtest i Traffic Guard:** Testy Ookla, Cloudflare i Fast.com z automatycznym fallbackiem kaskadowym oraz wstępną weryfikacją ciszy sieciowej w LAN przed pomiarem.
- **Diagnostyka tras (MTR) i Bufferbloat:** Automatyczna rotacja celów Tier-1 przy wykryciu strat pakietów oraz ocena opóźnień pod obciążeniem (`A+..F`).
- **Audyt Pełny & Raporty PDF:** 3 niezależne serie pomiarowe per moduł, klasyfikacja awarii trwałych (`> 1 min`) vs chwilowych oraz techniczne raporty diagnostyczne PDF.
- **Samoobrona pamięciowa (Watchdog):** Monitorowanie rzeczywistego zużycia RAM w cgroups (z odjęciem zwalnialnego `inactive_file` page cache), load-shedding powyżej 70% i bezpieczny restart (`exit 42`) powyżej 90%.

## Uruchomienie natywne na Linuxie (bez Dockera)

### 1-Click Installer (`systemd`)

Wymagany zainstalowany kompilator **Go** w systemie:

```bash
git clone https://github.com/avn3r90/netprobe.git
cd netprobe
sudo ./install.sh
```

Skrypt kompiluje statyczną binarkę do `/opt/netprobe/netprobe`, doinstalowuje `mtr-tiny` oraz `iputils-ping`, rejestruje usługę `netprobe.service` i uruchamia serwer na porcie `44555`.

### Uruchomienie lokalne i testy

```bash
# Uruchomienie wszystkich testów jednostkowych
go test -v ./...

# Kompilacja ze źródeł i start ręczny (wymaga uprawnień raw socket dla ICMP)
CGO_ENABLED=0 go build -ldflags="-s -w" -o netprobe ./cmd/netprobe
sudo ./netprobe
```

## Zmienne środowiskowe

| Zmienna | Domyślna wartość | Opis |
|---|---|---|
| `PORT` | `44555` | Port nasłuchiwania HTTP panelu i API |
| `DATA_DIR` | `./data` (`/data` w Dockerze) | Katalog przechowujący bazę danych SQLite |
| `ROUTER_IP` | *(puste)* (`192.168.50.1` w compose) | Adres IP lokalnego routera / bramy |
| `PING_INTERVAL_SEC` | `180` | Bazowy interwał próbkowania ICMP (w sekundach) |
| `DNS_INTERVAL_SEC` | `180` | Interwał testów resolverów DNS (w sekundach) |
| `HTTP_INTERVAL_SEC` | `180` | Interwał testów dostępności HTTP/HTTPS (w sekundach) |
| `SPEEDTEST_INTERVAL_MIN` | `10` | Interwał automatycznego Speedtestu w minutach (`0` = tylko na żądanie) |
| `AUTO_MTR_ON_LOSS` | `true` | Automatyczne uruchomienie diagnostyki MTR przy wykryciu strat pakietów |
| `MTR_TARGET` | `8.8.8.8` | Domyślny cel diagnostyki MTR |
| `MTR_BACKEND` | `traceroute` | Backend diagnostyki tras na Linuxie (`traceroute` lub `mtr`) |
| `ADDITIONAL_TARGETS` | `8.8.8.8,9.9.9.9,...` | Lista domyślnych zewnętrznych celów referencyjnych |
| `GOMEMLIMIT` | `512MiB` | Wewnętrzny limit pamięci runtime Go (poniżej limitu kontenera) |
| `GOGC` | `50` | Agresywność odśmiecacza pamięci Go |
| `TZ` | `Europe/Warsaw` | Strefa czasowa dla wykresów, logów i raportów PDF |
