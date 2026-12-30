# Changelog

Wszystkie istotne zmiany w projekcie NetProbe są dokumentowane w tym pliku.
Format bazuje na [Keep a Changelog](https://keepachangelog.com/pl/1.0.0/), a wersjonowanie na [Semantic Versioning](https://semver.org/).

## [0.11.11] - 2026-12-30

### Naprawiono i ulepszono
- **Naprawiony wyciek slotów PID w cgroup v2 (`mtr` → `traceroute`):** domyślnym backendem diagnostyki tras na Linuxie w `internal/monitor/mtr.go` jest teraz `traceroute` (z pełnym obliczaniem `StDev` i testem `TestParseTracerouteOutput`), eliminując wyciek `+1 PID` w `pids.current` na każde uruchomienie `mtr`/`mtr-packet` na jądrze `7.3.9-0-lts`. Opcjonalny powrót do `mtr` możliwy jest przez `MTR_BACKEND=mtr`.
- **Lepsza diagnostyka błędów komend sieciowych:** dodano `runCommandOutput`, który dołącza `stderr` do zwracanego błędu z `mtr` i `traceroute`.
- **Konfiguracja Dockera (`docker-compose.yml`, `Dockerfile`):** dodano `init: true` (właściwy reaper procesów PID 1), zmieniono `healthcheck` na exec-form `["CMD", "curl", "-fsS", "http://127.0.0.1:44555/api/health"]` (bez dodatkowego `sh`) oraz zwiększono `pids_limit` ze `100` do `256`.

## [0.11.10] - 2026-12-26

### Naprawiono i ulepszono
- **Jedno źródło prawdy dla wersji (`config.Version`):** przeniesiono stałą wersji do `internal/config/config.go` (`0.11.10`) i usunięto zahardkodowane `"0.8.0"` w endpointach `/api/status`, `/api/health` i `/health` (`internal/web/server.go`).
- **Spójne domyślne zmienne środowiskowe:** wyrównano wartości domyślne w `Dockerfile` i `README.md` do `internal/config/config.go` i `docker-compose.yml` (`PING_INTERVAL_SEC=180`, `DNS_INTERVAL_SEC=180`, `HTTP_INTERVAL_SEC=180`, `SPEEDTEST_INTERVAL_MIN=10`, `GOMEMLIMIT=512MiB`, `GOGC=50`).
- **Deterministyczny test `Traffic Guard`:** wydzielono `checkTrafficSilenceWithReader` w `internal/monitor/traffic_guard.go`, dzięki czemu `TestCheckTrafficSilenceWarnMode` testuje warianty `CLEAR` i `BUSY` (`warn`) w sposób powtarzalny niezależnie od ruchu sieciowego na hoście.

## [0.11.9] - 2026-12-20

### Dodano
- **Czas ostatniego pomiaru na wszystkich 7 kafelkach KPI:** każdy kafelek na górnym pasku wyświetla teraz czas relatywny (`⏱ <1 min temu`, `⏱ X min temu`, `⏱ X godz. temu`) w osobnej dolnej linii w kolorze statusu pomiaru, a w tooltipie po najechaniu dokładną godzinę `HH:MM:SS`.
- **Backend (`/api/summary`):** dodano pola `last_ping_at` i `last_dns_at` do `SummaryStats`.

### Zmieniono
- **Kafelek `JAKOŚĆ MOS`:** usunięto dopisek w nawiasie (np. `(Idealny VoIP/E-sport)`), aby wszystkie 7 kafelków miało spójną wysokość i miejsce na czas ostatniego pomiaru.
- **Tooltip wykresu Multi-Ping:** przełączono interakcję z `mode: 'index'` na `mode: 'nearest'` (`axis: 'xy'`), dzięki czemu najechanie na konkretną linię pokazuje wyłącznie etykietę i RTT tego jednego celu.

## [0.11.8] - 2026-12-18

### Dodano
- **Automatyczna rotacja silników Speedtest (`rotate`):** każdy kolejny pomiar w tle (oraz w audycie okresowym) przełącza się cyklicznie między **`ookla` → `cloudflare` → `fast`** (z zachowaniem fallbacku w razie błędu któregoś dostawcy).
- Nowa opcja `🔄 Rotacja` dostępna zarówno jako domyślny silnik w Ustawieniach, jak i w szybkim selektorze na pasku topologii.

## [0.11.7] - 2026-12-18

### Naprawiono i ulepszono
- **Walidacja wyników Speedtestu (`0 Mbps`):**
  - `runCloudflare()` wysyła teraz nagłówki `User-Agent`/`Referer`, sprawdza `HTTP 200` i odrzuca wynik `<= 0.1 Mbps` zamiast zapisywać fałszywe `0 Mbps`.
  - `runOokla()` oraz `runSpeedtestWithFallback()` odrzucają pomiary `<= 0.1 Mbps`, automatycznie przełączając się na kolejny silnik w kaskadzie (`ookla → cloudflare → fast`).
- **Wykres Multi-Ping 24H:** kluczowanie po pełnym znaczniku czasu `p.time` (koniec kolizji `HH:MM` z poprzedniego dnia) oraz `spanGaps: false` (koniec prostych linii przez cały wykres przy braku starszych próbek).
- **Spójny harmonogram próbkowania (3 min) & Speedtest (10 min):**
  - `runDNSLoop()` i `runHTTPLoop()` korzystają dynamicznie z wybranego interwału próbkowania (domyślnie `3 min` w dzień, `60s` w nocy).
  - Dodano osobne, konfigurowalne w UI ustawienie **Cykliczny Speedtest w tle** (`speedtest_interval_min`, domyślnie `10 min`).
- **Lista celów (`1.1.1.1`):** dodano `1.1.1.1` (Cloudflare DNS) do `/api/targets` oraz `1.1.1.1`/`9.9.9.9` do `vitalTargets`.

## [0.11.6] - 2026-12-18

### Naprawiono i ulepszono
- **Zwalnianie pamięci `speedtest-go` po testach (`SpeedtestRunner`, `BufferbloatRunner`):** tworzenie świeżego klienta `speedtest.New()` per pomiar oraz wywoływanie `httpClient.CloseIdleConnections()` po zakończeniu testu, aby nie przetrzymywać w pamięci list serwerów i buforów między cyklami.
- **Dostrojone progi `Watchdog`:** podniesienie progu `warningThreshold` na `75%` (histereza powrotu `3%` → `72%`, przy zachowanym miękkim `softTrimThreshold` na `45%`), aby chwilowe piki po speedteście nie blokowały trwale pętli DNS/Speedtest/Audyt.
- **Diagnostyka pamięci w `/api/status`:** dodano pola `heap_alloc_mb`, `heap_inuse_mb`, `heap_idle_mb`, `heap_released_mb`, `stack_inuse_mb` oraz `num_goroutine` do obiektu `memory_watchdog`.
- **Pełna retencja na wykresie 24H:** zwiększono limit bucketów `GetPingSeries` z `1500` do `3000` dla 7 celów równolegle.

## [0.11.5] - 2026-12-13

### Dodano
- **Więcej niezależnych celów na wykresie Multi-Ping:** dodano `1.1.1.1` (Cloudflare) do domyślnych celów oraz wydzielono osobne serie i legendę dla `1.1.1.1` (Cloudflare) i `9.9.9.9` (Quad9) obok `Router`, `ISP`, `8.8.8.8` i `Własne cele`.

### Naprawiono
- **Dopasowanie kafelka `PRZEPUSTOWOŚĆ` (`#ribbonSpeedCell`):** zwiększono elastyczną szerokość kafelka i dopasowano rozmiar fontu `#kpiSpeed`, aby wartości takie jak `↓573 / ↑538 Mbps` mieściły się bez przycinania.

## [0.11.4] - 2026-12-13

### Dodano
- **Idle Memory Reclaimer & Soft Trim w `Watchdog`:**
  - Nowy hook `RegisterTrimHook()` oraz `Store.ShrinkMemory()` (`PRAGMA shrink_memory;`).
  - Automatyczne sprzątanie pamięci w tle (nie częściej niż co 2 minuty), gdy zużycie RAM osiągnie miękki próg 45% lub w *idle* zalega `> 32 MB` niezwolnionej sterty (`HeapIdle - HeapReleased`), bez aktywowania trybu `load-shedding`.
  - Test jednostkowy `TestWatchdogTrimHookAndIdleReclaim`.

### Zmieniono
- Obniżono domyślny `GOMEMLIMIT` z `800MiB` do `512MiB` (w `cmd/netprobe/main.go` i `docker-compose.yml`) oraz ustawiono `GOGC=50` w `docker-compose.yml`.

## [0.11.3] - 2026-12-13

### Naprawiono
- **Blokada pętli w tle przez `Watchdog` (`ReadMemoryMetrics`):**
  - Usunięto podłogę `m.Sys` z odczytu pamięci cgroup v1/v2 (oraz `HeapReleased` w trybie fallback), ponieważ `runtime.MemStats.Sys` zachowuje wirtualne rezerwacje po `debug.FreeOSMemory()` i utrzymywało `IsHighPressure` na stałe powyżej 70%, zatrzymując cykliczne testy DNS, HTTP, Speedtest oraz audyty 15-minutowe.
  - Ograniczono powtarzanie logu ostrzegawczego watchdoga do 1 wpisu na 60 sekund.
  - Dodano `runtime.GC()` + `debug.FreeOSMemory()` po zakończeniu `TriggerSpeedtest()` oraz `RunFullAuditCycle()`.
- **Fallback Speedtestu w audycie okresowym:** `RunFullAuditCycle()` współdzieli teraz kaskadę awaryjną `ookla → cloudflare → fast` z `TriggerSpeedtest()`.
- **Czytelność paska protokołów w jasnych motywach:** poprawiono kontrast `.protocol-health-strip` i `.proto-pill` w motywach `light`, `high-contrast` i `high-contrast-light`.

## [0.11.2] - 2026-12-05

### Dodano
- **Jasny motyw wysokiego kontrastu (`high-contrast-light`):** białe tło `#ffffff`, czarny tekst `#000000`, obramowania `2px`, niebieskie ramki fokusu (`#1d4ed8`) oraz wysokokontrastowa paleta dla `Chart.js`.
- **4 tryby motywu w nagłówku:** cykliczne przełączanie `Ciemny` → `Jasny` → `Wysoki kontrast (ciemny)` → `Wysoki kontrast (jasny)` z zapisem w `localStorage`.

### Zmieniono
- Zaktualizowano linki repozytorium w `README.md` na `https://github.com/avn3r90/netprobe.git`.

## [0.11.1] - 2026-12-04

### Dodano
- **Motyw wysokiego kontrastu (`high-contrast`):** czarne tło `#000000`, biały tekst `#ffffff`, wyraźne obramowania `2px`, żółte ramki fokusu (`#fde047`) oraz wysoki kontrast wykresów `Chart.js`.
- **Trzy tryby motywu w nagłówku:** cykliczne przełączanie `Ciemny` → `Jasny` → `Wysoki kontrast` (`☀️ JASNY` / `◐ KONTRAST` / `🌙 CIEMNY`) z zapisem w `localStorage`.

### Zmieniono
- Zaktualizowano `README.md` (przeniesienie listy ostatnich zmian na sam początek pliku).

## [0.11.0] - 2026-12-04

### Dodano
- **Powiadomienie o nowej wersji z GitHub (`avn3r90/netprobe`):**
  - Backend: `VersionChecker` z 1-godzinnym cache w pamięci, fallbackiem do `/tags` oraz endpointem `GET /api/version/check`.
  - Frontend: plakietka `#updateAvailableBadge` w nagłówku oraz zamykany toast `#updatePopup` zapamiętywany w `sessionStorage`.
- **Motywy interfejsu (Ciemny / Jasny / Wysoki kontrast):**
  - Przełącznik w nagłówku (`☀️ JASNY` / `◐ KONTRAST` / `🌙 CIEMNY`) z zapisem w `localStorage` (`netprobe_theme`) oraz dynamicznym odświeżaniem kolorów osi, siatki i legend w `Chart.js`.

### Zmieniono
- **Czysty monitoring techniczny:** usunięto odniesienia do SLA, UKE, umów i reklamacji z interfejsu WWW, logów silnika, alertów webhook oraz wszystkich 3 szablonów raportów PDF.

## [0.10.1] - 2026-12-04

### Zmieniono
- **Rozdzielenie widoków `MULTI-PING` i `SMOKEPING` w interfejsie WWW:**
  - Główny panel `1. TELEMETRIA OPÓŹNIEŃ I STABILNOŚCI TRANSMISJI` prezentuje teraz wyłącznie tryb **Multi-Ping** (`Router`, `ISP`, `8.8.8.8`, `Własne`), co upraszcza widok operacyjny i eliminuje zbędny przełącznik z ekranu głównego.
  - Tryb **SmokePing** (chmura rozrzutu `Min..P95`, `Mediana P50`, `Średnia Avg`, `Max Spike`) został przeniesiony do modalu **`☁️ SMOKEPING & ANALIZA`** (`modalPing`) i uruchamia się automatycznie po wybraniu pojedynczego celu w filtrze.

## [0.10.0] - 2026-12-04

### Dodano
- **Pełny Dual-Stack (IPv4 + IPv6):**
  - Rozdzielenie zapytań DNS na rekordy `A` (`ip4`) i `AAAA` (`ip6`) oraz sond HTTP na `tcp4` / `tcp6`.
  - Automatyczne wykrywanie obecności globalnego adresu IPv6 na hoście/kontenerze (`DetectHostIPv6Support`) oraz diagnoza stanów `DUAL_STACK_OK`, `IPV4_ONLY_HOST`, `IPV6_HANGING` (DS-Lite/RA blackhole), `IPV4_DEGRADED_IPV6_OK` i `BOTH_DOWN`.
  - Tabela `dualstack_samples`, endpointy `GET /api/dualstack/latest`, `POST /api/dualstack/run` oraz metryki `netprobe_dualstack_*` w `/metrics`.
- **Zaawansowana weryfikacja DNS (`RCode`, DNSSEC, Hijacking / Captive Portal):**
  - Sonda wire-level (`golang.org/x/net/dns/dnsmessage`) z EDNS0 (`DO=1`) odczytująca `RCode`, flagę `AuthenticData` (`AD`) oraz zwrócone adresy IP.
  - Audyt wykrywający *NXDOMAIN hijacking* (`.invalid`) oraz przekierowania na adresy prywatne / CGNAT (*Captive Portal*), z zapisem w `dns_security_audits` oraz endpointami `GET /api/dns/security`, `POST /api/dns/security/run`.
- **Wzbogacenie MTR o numery ASN i detekcję zmian trasy (`REROUTE`):**
  - Mapowanie IP → ASN i nazwa operatora przez Team Cymru DNS TXT z ograniczonym cache'em w pamięci (`ASNCache`, max 500 wpisów, TTL 24h) oraz pulą 4 workerów.
  - Wyliczanie skrótu ścieżki AS-ów (`ASPathHash`) i automatyczne rejestrowanie incydentu `REROUTE` + powiadomienia Webhook przy zmianie trasy operatorskiej.
- **Ulepszony model MOS (ITU-T G.107 z `BurstR`) & Mikro-sonda UDP / TWAMP-lite:**
  - Wyliczanie współczynnika strat seryjnych `BurstR` (model Gilberta-Elliotta) w `GetSummaryStats` oraz uwzględnienie go w formule `Ie-eff` modelu MOS.
  - Nowy moduł `internal/monitor/udp_probe.go` (`25` pakietów co `20 ms`) mierzący wygładzony jitter RFC 3550, straty seryjne oraz pakiety poza kolejnością (`GET /api/udp/latest`, `POST /api/udp/probe`).
- **Detekcja zmian publicznego IP / CGNAT & opcjonalny poller SNMP v2c:**
  - Śledzenie zmian publicznego IP w `runGeoLoop` (zdarzenie `IP_CHANGE` w `incidents` i alert webhookiem) oraz wykrywanie adresów CGNAT.
  - Lekki klient SNMP v2c w czystym Go (`internal/monitor/snmp.go`) odczytujący liczniki błędów interfejsu routera (`ifInErrors`, `ifOutErrors`, `ifInDiscards`, `sysUpTime`) przy `snmp_enabled=1`.

### Zmieniono / Poprawiono
- **Link Contention Guard i refaktoryzacja silnika (`engine.go`):**
  - Wstrzymywanie cykli `Ping` i `HTTP` podczas aktywnego testu Speedtest lub Bufferbloat, konsolidacja `TriggerSpeedtest`/`TriggerSpeedtestMulti`, deduplikacja zapytań IPv4 w Dual-Stack oraz wspólna szyna anomalii `recordAnomaly`.
- **Odświeżenie interfejsu WWW (UI/UX):**
  - Klikalny pasek zdrowia protokołów pod topologią (`PATH MTU`, `DUAL-STACK`, `DNSSEC / HIJACK`, `UDP JITTER`, `/metrics`).
  - Wyświetlanie ścieżki AS-ów, plakietek `ASN` i odznaki `🔀 REROUTE` w tabeli MTR, tabela faz HTTP/TLS (`DNS → TCP → TLS → TTFB`) w modalu DNS oraz konfiguracja Webhooków z przyciskiem testowym w Ustawieniach.
  - Poprawki typografii (`white-space: nowrap` dla `Mbps`/`ms`), przycinanie długich hostów w `CELE POMIAROWE`, hierarchia przycisków w nagłówku oraz dynamiczny `pointRadius` na wykresie liniowym.

## [0.9.0] - 2026-12-04

### Dodano
- **Rozbicie faz połączenia HTTP/TLS (`httptrace`):**
  - Zimna sonda HTTP/TLS (`DisableKeepAlives: true`) mierząca osobno czasy `DNS`, `TCP Connect`, `TLS Handshake` oraz `TTFB` (bez zafałszowania przez `Keep-Alive` i bez wycieku gniazd).
  - Rozszerzenie schematu SQLite (`http_samples` o kolumny `dns_ms`, `tcp_connect_ms`, `tls_handshake_ms`, `ttfb_ms`) oraz dodanie endpointu `GET /api/http/latest`.
- **Sonda TCP Ping i detekcja ICMP Rate-Limitingu (CoPP):**
  - Dodanie `RunTCPPing` i `VerifyICMPRateLimit` weryfikujących osiągalność hostów na portach TCP (`443`, `80`, `53`).
  - Automatyczna korelacja w `evaluateIncident()`: jeśli ICMP zwraca 100% strat, ale TCP odpowiada wzorowo, silnik klasyfikuje stan jako blokadę/rate-limiting ICMP i nie zgłasza fałszywej awarii `OUTAGE`.
- **Automatyczna detekcja Path MTU / PMTUD Blackhole:**
  - Nowy moduł `internal/monitor/pmtud.go` sondujący ścieżkę pakietami ICMP z bitem `DF` (*Don't Fragment*) dla progów `1500`, `1492`, `1448`, `1400`, `1280` B.
  - Wykrywanie ograniczeń PPPoE (`1492 B`), narzutów VPN/CGNAT oraz czarnych dziur PMTUD; zapis historii w tabeli `pmtud_samples` oraz endpointy `GET /api/pmtud/latest` i `POST /api/pmtud/run`.
- **Alerting Push (Webhooki) i Endpoint Prometheus `/metrics`:**
  - Obsługa powiadomień dla **ntfy, Discord, Slack, Telegram** oraz generycznych webhooków JSON (z histerezą – alerty wysyłane wyłącznie dla awarii trwałych `PERSISTENT`, ich rozwiązania i spadków SLA, z per-typem cooldownem).
  - Wystawienie metryk OpenMetrics/Prometheus pod `GET /metrics` oraz endpoint testowy `POST /api/alerts/test`.

## [0.8.2] - 2026-12-01

### Dodano / Zaktualizowano
- **Szybki Start (Quick Guide – jak szybko postawić serwer) w [README.md](README.md):**
  - Kompletna instrukcja wdrożenia w 60 sekund za pomocą **Docker Compose** (w tym konfiguracja `ROUTER_IP`, uprawnienia `NET_RAW`/`NET_ADMIN`, limity pamięci oraz procedura aktualizacji `git pull && docker compose up -d --build`).
  - Instrukcja natywnej instalacji na hoście Linux przez `install.sh` (`systemd`) oraz ręcznej kompilacji ze źródeł (`CGO_ENABLED=0`).
  - Przejrzysta tabela wszystkich zmiennych środowiskowych (`PORT`, `DATA_DIR`, `ROUTER_IP`, interwały, `GOMEMLIMIT`, `GOGC`, `TZ`) oraz podsumowanie nowości serii `v0.8.x`.
- **Synchronizacja wersji `v0.8.2`:**
  - Zaktualizowano stałą `Version` w `cmd/netprobe/main.go`, tytuł strony i etykietę wersji w nagłówku UI (`internal/web/static/index.html`) oraz dokumentację.

## [0.8.1] - 2026-11-24

### Naprawiono
- **Rozliczanie pamięci cgroups w wątku nadzorczym (Watchdog):**
  - Wyeliminowanie fałszywych alarmów podwyższonego zużycia RAM kontenera (spowodowanych przez jądro linuksowe buforujące odczyty/zapisy SQLite w `inactive_file` page cache).
  - Wdrożenie algorytmu zgodnego z `docker stats`: odejmowanie zwalnialnej pamięci podręcznej plików `inactive_file` (cgroup v2) oraz `total_inactive_file` (cgroup v1) od sumarycznego licznika `memory.current`.
  - Zagwarantowanie ochrony przed fałszywym odrzucaniem testów przepustowości (`load-shedding`) i blokowaniem cykli DNS/HTTP po kilku dniach ciągłej pracy kontenera.
- **Inicjalne sondowanie i kaskadowy fallback silników Speedtest:**
  - Natychmiastowe uruchomienie pierwszego cyklu odpytywania resolverów DNS oraz testów HTTP zaraz po starcie procesu (eliminacja początkowego wskazania `RESOLV DNS: 0.0 ms`).
  - Automatyczne wyzwolenie wstępnego testu przepustowości po 20 sekundach od startu aplikacji, jeśli w bazie brakuje próbek w oknie interwału (użytkownik nie musi czekać 4 godzin na pierwsze zapełnienie wykresu).
  - Kaskadowy fallback silników pomiaru przepustowości: w razie problemów z łącznością z serwerami Ookla w środowisku kontenerowym aplikacja automatycznie próbuje wykonać pomiar za pośrednictwem Cloudflare CDN lub Fast.com (Netflix).
- **Wizualizacja zerowej utraty pakietów (Packet Loss UX) i detekcja strat na wszystkich celach:**
  - Rozszerzenie rejestracji utraty pakietów na każdy badany węzeł (router domowy, najbliższy węzeł ISP, WAN 4.2.2.2 oraz cele własne).
  - Zastąpienie mylącego, pustego czarnego pola przy 0.00% strat czytelnym wskaźnikiem: zielona linia bazowa oraz plakietka `🟢 100% dostarczonych pakietów (0.00% strat)` na wykresie i w podtytule karty.
  - Komunikat stanu oczekiwania na wykresie przepustowości w przypadku świeżej instalacji przed wykonaniem pierwszego testu.

## [0.8.0] - 2026-11-22

### Dodano
- **Architektura Bounded Memory & Ograniczone Struktury Danych:**
  - Wprowadzenie w pamięci RAM bufora pierścieniowego `PingRingBuffer` o stałym rozmiarze (okno ostatnich 15 minut / max 1000 próbek) z automatycznym wygaszaniem najstarszych wpisów.
  - Zastąpienie surowych zrzutów próbek agregacją kubełkową (downsampling SQL) w zapytaniach telemetrycznych (`GetPingSeries`), redukujące alokacje sterty Go i rozmiar przesyłanych struktur z ponad 100 MB do poniżej 100 KB.
  - Ograniczenie puli połączeń SQLite (`SetMaxOpenConns`, `SetMaxIdleConns`, cache page size) oraz okresowe checkpointowanie dziennika WAL.
- **Wątek Nadzorczy Samoobrony Procesu (Memory Watchdog):**
  - Ciągłe monitorowanie zużycia RAM kontenera i procesu co 3 sekundy (odczyt natywny Linux cgroup v2 `memory.current`, cgroup v1 lub RSS/Go runtime).
  - Próg ostrzegawczy (>= 70%): aktywacja mechanizmu samoobrony (load-shedding), redukcja buforów, checkpoint bazy SQLite, wstrzymanie ciężkich zadań pomiarowych oraz natychmiastowy zwrot pamięci do systemu operacyjnego (`runtime.GC()` i `debug.FreeOSMemory()`).
  - Próg krytyczny (>= 90%): kontrolowany restart procesu z kodem `exit 42` po bezpiecznym zrzuceniu i zamknięciu bazy, co umożliwia Dockerowi natychmiastowy czysty restart bez twardego OOM killera i bez destabilizacji pozostałych kontenerów na hoście.
- **Ograniczona Współbieżność i Pule Workerów (Semafory):**
  - Zastąpienie nieograniczonego uruchamiania goroutine semaforami workerów: pinger (max 4), testy DNS (max 3), testy HTTP (max 2).
  - Wyeliminowanie wycieków połączeń: współdzielony `http.Client` ze stałą pulą połączeń keep-alive oraz obowiązkowe zrzucanie/drenowanie ciał odpowiedzi HTTP przed zamknięciem gniazd.
- **Wewnętrzny Limit Pamięci Runtime (GOMEMLIMIT) i Ograniczenia Kontenera:**
  - Konfiguracja `GOMEMLIMIT=800MiB` (~80% limitu kontenera) oraz `GOGC=100` w kodzie aplikacji, pliku Dockerfile oraz `docker-compose.yml`, zmuszająca odśmiecacz GC do agresywnego działania przed interwencją jądra.
  - Wprowadzenie w `docker-compose.yml` limitów `mem_limit: 1g`, `memswap_limit: 1g` (całkowita blokada ucieczki do swapu dyskowego) oraz `pids_limit: 100`.

## [0.7.0] - 2026-11-18

### Dodano
- **Strażnik Bezczynności Sieci (Traffic Guard // Metodyka UKE PRO Speed Test):**
  - Automatyczna weryfikacja ciszy sieciowej interfejsu (badanie ruchu LAN/hosta w oknie ~1.2s) przed wykonaniem każdego pomiaru przepustowości Speedtest (zarówno testów ręcznych, jak i cyklicznych audytów SLA).
  - Ochrona przed fałszywymi zarzutami naruszenia SLA: eliminacja sytuacji, w których lokalne pobieranie, streaming wideo lub aktualizacje w tle w sieci domowej fałszowały wynik pomiaru i prowadziły do niezasadnych roszczeń reklamacyjnych.
  - Bezpośredni, natywny odczyt liczników interfejsów sieciowych (brak CGo, brak zewnętrznych zależności):
    - **Windows:** Wykorzystanie Win32 API `GetIfTable2Ex` (`golang.org/x/sys/windows`).
    - **Linux / Docker:** Odczyt liczników `rx_bytes` i `tx_bytes` z `/proc/net/dev`.
  - Konfigurowalny próg tła (domyślnie `2.0 Mbps` wg norm certyfikowanego pomiaru UKE) oraz tryby działania:
    - `warn` (domyślny): Zezwala na dokończenie pomiaru, oznacza próbkę jako `BUSY` z dokładnym rozmiarem tła i zamieszcza zastrzeżenie prawne UKE w dzienniku incydentów.
    - `strict`: Rygorystyczny tryb UKE przerywający i blokujący test w przypadku braku pełnej bezczynności łącza.
  - Przycisk szybkiego badania tła w czasie rzeczywistym w panelu Ustawień oraz etykiety Traffic Guard na kartach poszczególnych silników (Ookla, Cloudflare, Fast.com).

## [0.6.0] - 2026-11-18

### Dodano
- **Wykresy i rozkład opóźnień w stylu SmokePing (SmokePing Latency & Jitter Heatmap):**
  - Nowy interaktywny tryb wykresu **☁️ SMOKEPING** w głównym panelu telemetrii:
    - Prezentacja stabilnej mediany opóźnień (p50) zamiast podatnej na zafałszowanie pojedynczymi pikami średniej.
    - Wizualizacja chmury rozrzutu ("dymu") pakietów (Min do P95/Max) oraz linii średniej (Avg), uwidaczniająca niestabilność buforów ISP i mikro-przycięcia.
    - Szybki przełącznik badanego celu (Internet 8.8.8.8, ISP, Router, Własne).
  - **Heatmapa rozkładu opóźnień (Latency Buckets):**
    - Podział próbek w oknie analitycznym na 5 koszyków opóźnień (<15ms, 15-30ms, 30-60ms, 60-100ms, >100ms) z wyliczaniem procentowego udziału i paska rozkładu.
    - Wzbogacona matryca statystyczna o percentyle `p50`, `p95`, `p99 / Max Spike` oraz wskaźnik rozrzutu dymu (`p95 - Min`).
  - **Próbkowanie pakietowe:**
    - Zwiększenie serii próbkowania ICMP do 6 pakietów wysyłanych z interwałem 100 ms dla uzyskania rzeczywistego rozkładu statystycznego bez opóźniania pętli monitoringu.

## [0.5.0] - 2026-11-18

### Dodano
- **Wielosilnikowy Speedtest (Multi-Engine Throughput Testing):**
  - Obsługa trzech niezależnych silników pomiaru przepustowości:
    - **Ookla Speedtest** (oficjalna sieć serwerów Speedtest.net),
    - **Cloudflare Edge** (globalna sieć brzegowa Anycast CDN `speed.cloudflare.com`),
    - **Netflix Fast.com** (serwery Open Connect Appliance / OCA CDN).
  - Tryb porównawczy **⚡ Porównaj wszystkie 3** wykonujący sekwencyjny pomiar przepustowości i opóźnień na każdym z dostawców.
- **Detekcja throttlingu i dyskryminacji peeringowej ISP:**
  - Automatyczna analiza rozbieżności przepustowości pomiędzy oficjalnymi serwerami pomiarowymi (Ookla) a rzeczywistymi sieciami dostarczania treści wideo (Netflix CDN) i chmury (Cloudflare).
  - Wykrywanie sztucznego priorytetyzowania ruchu speedtestowego przez operatora kosztem realnych usług.
- **Konfiguracja domyślnego silnika pomiarowego:**
  - Nowa opcja w Ustawieniach (`speedtest_default_engine`) określająca dostawcę dla cyklicznych audytów i testów w tle.
  - Szybki selektor silnika w pasku akcji oraz w widoku analizy SLA.

## [0.4.0] - 2026-11-16

### Dodano
- **Kwalifikacja awarii trwałej i naruszeń SLA (Metodyka UKE & ITIL):**
  - Konfigurowalny w minutach próg awarii trwałej w Ustawieniach (domyślnie 1 min).
  - Rozróżnienie awarii ciągłych (`OUTAGE`, `PACKET_LOSS`, `HIGH_LATENCY`) ze statusem `TRWA TERAZ` / `ROZWIĄZANA` od punktowych próbkowania wydajnościowego (`SPEED_DEGRADATION`) ze statusem `ODNOTOWANO`.
  - Mechanizm automatycznego domykania osieroconych zdarzeń po restarcie (`CloseStaleActiveIncidents`).
- **Przebudowany generator raportów PDF:**
  - Precyzyjny 7-kolumnowy układ tabeli rejestru incydentów z eliminacją nachodzenia tekstu i komórek.
  - Zabezpieczenie szerokości kolumn i wycieków obramowań.

## [0.3.0] - 2026-11-15

### Dodano
- **Eksport Rejestru Zdarzeń i Dziennika Awarii do formatu PDF:**
  - Generowanie wielostronicowych dokumentów PDF z ewidencją przerw w dostępie do Internetu i degradacji SLA.
  - Zestawienie metryk dowodowych dla celów reklamacyjnych (art. 104 Prawa Telekomunikacyjnego).
- **Aktualizacja węzłów referencyjnych:**
  - Wycofanie adresu `1.1.1.1` ze stałych celów testowych na rzecz `8.8.8.8` (Google) i `9.9.9.9` (Quad9).
- **Konteneryzacja:**
  - Migracja obrazów bazowych Alpine do wersji latest z automatycznym `apk upgrade`.

## [0.2.0] - 2026-11-13

### Dodano
- **Wskaźniki telemetryczne KPI w czasie rzeczywistym:**
  - Klasyfikacja stanu łącza w oparciu o 3 stany zdrowia (zielony, żółty, czerwony) dla opóźnienia, jittera, utraty pakietów, przepustowości SLA, DNS, MOS i Bufferbloat.
  - Interaktywne kafelki otwierające dedykowane panele analityczne.
- **Wzmożone nocne próbkowanie jakości (Off-peak):**
  - Konfigurowalne gęstsze próbkowanie w godzinach nocnych na bezczynnej sieci domowej.
- **Certyfikowany Audyt Pełny (3x per moduł):**
  - Trzykrotne powtórzenie każdej serii pomiarowej z uśrednieniem wyników dla wykluczenia zakłóceń chwilowych.

## [0.1.0] - 2026-11-12

### Dodano
- **Pierwsze wydanie NetProbe:**
  - Ciągły monitoring opóźnienia (Ping ICMP), stabilności (Jitter, Packet Loss) i dostępności DNS/HTTP.
  - Diagnostyka przeskoków hop-by-hop Traceroute (MTR).
  - Pomiar obciążenia bufora routera (Bufferbloat Grade A+..F).
  - Szacowanie jakości połączeń głosowych VoIP (wskaźnik ITU-T MOS).
  - Baza danych SQLite z automatyczną retencją 14 dni.
