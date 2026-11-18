# ⚡ NetProbe v0.7.0 - Konsola Telemetrii i Diagnostyki Sieciowej

Zaawansowane narzędzie w **Go (Golang)** do ciągłego próbkowania sieci, monitorowania opóźnień (Ping), stabilności (Jitter, Packet Loss, wykresy i heatmapa rozkładu SmokePing), strażnika ciszy sieciowej (**Traffic Guard** wg wytycznych UKE), wielosilnikowej przepustowości (Speedtest Ookla vs Cloudflare vs Netflix Fast.com), diagnostyki przeskoków (**MTR / Traceroute**) oraz dostępności usług (DNS, HTTP).

Zaprojektowane w stylistyce konsoli operacyjnej z interaktywną topologią sieci w czasie rzeczywistym, kalkulatorem transferów SLA, pełnoekranową analizą zakładek i bazą **SQLite** (retencja 14 dni).

---

## 🌟 Nowe możliwości w v0.7.0

1. **Strażnik Bezczynności Sieci (Traffic Guard // Metodyka UKE PRO Speed Test):**
   - Automatyczna weryfikacja ciszy sieciowej interfejsu (tło pobierania/wysyłania w sieci lokalnej i na hoście) tuż przed rozpoczęciem każdego pomiaru przepustowości (Speedtest Ookla, Cloudflare, Fast.com oraz audytów SLA).
   - Ochrona przed fałszywymi zarzutami naruszenia SLA: eliminacja sytuacji, w których pobieranie plików, streaming wideo lub aktualizacje w tle w sieci LAN zaniżały wynik pomiaru i prowadziły do nieuzasadnionych roszczeń.
   - Natywny odczyt liczników interfejsów sieciowych bez zewnętrznych narzędzi i bez CGo:
     - **Windows:** Pobieranie statystyk interfejsów przez Win32 API `GetIfTable2Ex` (`golang.org/x/sys/windows`).
     - **Linux / Docker:** Analiza liczników `rx_bytes` i `tx_bytes` z `/proc/net/dev`.
   - Konfigurowalny próg ciszy (domyślnie `2.0 Mbps` wg norm certyfikowanego pomiaru UKE) oraz dwa tryby pracy:
     - `warn` (domyślny): Zezwala na dokończenie pomiaru, rejestruje próbkę jako `BUSY` z dokładnym rozmiarem tła i zamieszcza zastrzeżenie prawne UKE w dzienniku incydentów i raportach.
     - `strict`: Rygorystyczny tryb UKE przerywający i blokujący test w przypadku braku pełnej bezczynności łącza.
   - Przycisk szybkiego badania tła w czasie rzeczywistym w panelu Ustawień oraz etykiety Traffic Guard na kartach poszczególnych silników i w nagłówku okna Speedtest.

---

## 🌟 Poprzednie nowości (v0.6)

1. **Wykresy i chmura rozrzutu opóźnień w stylu SmokePing:**
   - Wprowadzenie dedykowanego trybu **☁️ SMOKEPING** w głównym panelu telemetrii:
     - Wykres oparty na stabilnej medianie (p50), eliminujący zakłamywanie trendu przez pojedyncze piki.
     - Wizualizacja chmury rozrzutu ("dymu") pakietów (Min do P95/Max) oraz linii średniej (Avg), uwidaczniająca mikro-przycięcia i niestabilność buforów ISP.
     - Szybki selektor celu (Internet 8.8.8.8, Węzeł ISP, Router domowy, Własne cele).
2. **Heatmapa rozkładu opóźnień (Latency Buckets Heatmap):**
   - Wizualny rozkład pakietów w oknie analitycznym z podziałem na 5 koszyków opóźnień (<15ms, 15-30ms, 30-60ms, 60-100ms, >100ms).
   - Pełna matryca percentyli (`p50`, `p95`, `p99 / Max Spike`) oraz wskaźnik rozrzutu dymu (`p95 - Min`).
3. **Zwiększona rozdzielczość próbkowania:**
   - Próbkowanie ICMP podniesione do 6 pakietów wysyłanych co 100 ms dla uzyskania wiarygodnego rozkładu statystycznego bez obciążania łącza.

---

## 🌟 Poprzednie nowości (v0.5)

1. **Wielosilnikowy Speedtest (Multi-Engine Speedtest):**
   - Zintegrowana obsługa trzech wiodących silników pomiarowych bez dodatkowych narzędzi zewnętrznych:
     - **Ookla Speedtest:** Tradycyjna, certyfikowana sieć serwerów Speedtest.net,
     - **Cloudflare Edge:** Globalna sieć Anycast CDN (`speed.cloudflare.com`) mierząca faktyczną przepustowość do chmury,
     - **Netflix Fast.com:** Bezpośrednie strumienie do serwerów Open Connect Appliance (OCA CDN) mierzące wydajność infrastruktury streamingowej w Polsce.
   - Tryb porównawczy **⚡ Porównaj wszystkie 3** wykonujący sekwencyjny test na wszystkich silnikach.
2. **Automatyczna detekcja throttlingu i dyskryminacji peeringowej ISP:**
   - Wykrywanie sytuacji, w których operator ISP sztucznie optymalizuje lub faworyzuje ruch do dedykowanych serwerów Ookla, podczas gdy ruch do Netflixa lub chmury Cloudflare jest dławiony.
3. **Konfigurowalny domyślny silnik pomiarowy:**
   - Możliwość zdefiniowania preferowanego silnika w Ustawieniach (`speedtest_default_engine`) dla automatycznych audytów i pomiarów w tle.
   - Szybki selektor silnika w pasku akcji topologii.

---

## 🌟 Poprzednie nowości (v0.4)

1. **Perfekcyjna czytelność i układ tabel w raportach PDF:**
   - Wyeliminowano nachodzenie na siebie tekstu i komórek w tabelach ewidencji incydentów w raportach PDF (Zgłoszenie Reklamacyjne / Historia 14 dni oraz Rejestr Zdarzeń).
   - Wprowadzono precyzyjny 7-kolumnowy układ tabeli z podziałem na `TYP INCYDENTU`, `KLASA`, `CZAS`, `ŹRÓDŁO AWARII`, `STATUS` i `OPIS DIAGNOSTYCZNY`.
   - Zabezpieczono komórki przed przelewaniem tekstu i wyciekiem kolorów obramowań.
2. **Kwalifikacja awarii trwałej i naruszeń SLA (Opcja A - Zgodna z UKE & ITIL):**
   - Konfigurowalny w minutach próg awarii trwałej w Ustawieniach (domyślnie 1 min).
   - Rozróżnienie awarii ciągłych (`OUTAGE`, `PACKET_LOSS`, `HIGH_LATENCY`) ze statusem `TRWA TERAZ` / `ROZWIĄZANA` od punktowych próbkowania wydajnościowego (`SPEED_DEGRADATION`) ze statusem `ODNOTOWANO` i czasem trwania `Pomiar punktowy`.
   - Automatyczne domykanie osieroconych zdarzeń po restarcie systemu (`CloseStaleActiveIncidents`).

---

## 🌟 Poprzednie nowości (v0.3)

1. **Dedykowany Raport PDF Rejestru Zdarzeń i Dziennika Awarii (`📄 RAPORT (PDF)`):**
   - Bezpośredni eksport pełnego dziennika incydentów sieciowych z okna "Rejestr zdarzeń i awarii" do profesjonalnego wielostronicowego formatu PDF.
   - Pełne respektowanie aktywnych filtrów wyszukiwania i klasyfikacji zdarzeń (Wszystkie, Awarie trwałe >1 min, Chwilowe dropy <1 min, Degradacje SLA).
   - Zestawienie metryk KPI (Łączna liczba awarii, Czas niedostępności, Wskaźnik Uptime SLA) oraz kolorystyczna ocena incydentów.
   - Prawny wniosek dowodowy do operatora telekomunikacyjnego (art. 104 Prawa Telekomunikacyjnego / Rozporządzenie PE i Rady UE 2015/2120).
2. **Wycofanie adresu `1.1.1.1` ze stałych celów testowych:**
   - Zastąpienie adresu `1.1.1.1` stabilniejszymi i reprezentatywnymi węzłami docelowymi: Google Public DNS (`8.8.8.8`) oraz Quad9 (`9.9.9.9`) w całej telemetrii ciągłej, rotacji Auto-MTR, badaniu Bufferbloat i topologii sieci.
3. **Optymalizacja i Certyfikowane Testy:**
   - Wersja 0.3 z pełnym pokryciem testami jednostkowymi, w tym generatorem raportów PDF zdarzeń `TestGenerateEventsReportPDF`.

---

## 🌟 Nowości wprowadzone w v0.2

1. **Dynamiczne Statusy Kolorystyczne Kafelków Telemetrycznych (KPI Ribbon):**
   - 3-kolorowy inteligentny system klasyfikacji zdrowia łącza w czasie rzeczywistym:
     - 🟢 **Zielony (Wzorowy / Dobry):** Parametry w 100% zgodne ze sztuką sieciową i SLA.
     - 🟡 **Żółty (Ostrzeżenie / Pogorszenie):** Chwilowe obciążenie bufora lub podwyższone opóźnienia.
     - 🔴 **Czerwony (Krytyczny / Naruszenie SLA):** Poważna degradacja, wysoka utrata pakietów (&gt;2%) lub spadek prędkości poniżej 70% umowy wg wytycznych UKE.
2. **Pełna Klikalność i Interaktywność Kafelków KPI:**
   - Każdy z 7 kafelków paska telemetrycznego (`Śr. Opóźnienie`, `Jitter`, `Utrata Pakietów`, `Przepustowość SLA`, `Resolv DNS`, `Jakość MOS`, `Bufferbloat Grade`) jest klikalny i otwiera powiązany panel analityczny z wykresem historycznym, percentylami i szczegółami.
3. **Zaktualizowana Dokumentacja Systemu (`📖 DOKUMENTACJA`):**
   - Dawna pigułka wiedzy przekształcona w pełną dokumentację systemową z opisem metryk, norm, kolorów kafelków, diagnostyki hop-by-hop i podstawy prawnej UKE / UE 2015/2120.
4. **Wbudowana Integracja z Forgejo (Homelab / Tailnet):**
   - Bezpośrednia synchronizacja kodu z prywatnym serwerem Git w sieci Tailscale.

---

## 🚀 Kluczowe możliwości architektury NetProbe

1. **Certyfikowany Audyt Pełny (Metodyka: 3x Próba per Moduł) & Hub Historii:**
   - Każdy test diagnostyczny (**Ping/Jitter/Loss, Benchmark DNS, Speedtest Download/Upload, Bufferbloat Grade A+..F, MTR Traceroute hop-by-hop, Wskaźnik VoIP MOS**) jest wykonywany w **3 niezależnych seriach pomiarowych**. Wyniki są uśredniane, co eliminuje chwilowe piki, zakłócenia buforów i daje materiał dowodowy o najwyższej wiarygodności technicznej i prawnej.
   - Wszystkie parametry każdego cyklu są konsolidowane w dedykowanej tabeli `audit_runs`.
   - **Centrum Historii Pomiarów (`📊 HISTORIA POMIARÓW`):** Zgrupowany, przejrzysty hub prezentujący historię wszystkich cykli z możliwością filtrowania (24h, 7 dni, 14 dni), agregatami wskaźników (średni download, realizacja SLA %, średni ping, średni MOS) oraz przyciskiem pobrania dedykowanego PDF-a dla każdego pomiaru.

2. **Dwa Dedykowane Moduły Eksportu do PDF z Kolorowaną Oceną Jakości (Pure Go):**
   - **Moduł 1 – Raport Audytu Zbiorczego (`📑 PEŁNY AUDYT + PDF`):**
     - Wyzwala pełen wielopróbkowy zestaw testów diagnostycznych w 5 krokach (po 3 próby w każdym).
     - Blokujący modal z animowanym paskiem postępu (0–100%) i statusem na żywo informującym o aktualnej serii (1/3, 2/3, 3/3).
     - **Nowa, czytelna estetyka raportu technicznego (2 strony A4):**
       - **Wyraziste kodowanie kolorystyczne:** Parametry zgodne z normą i SLA wytłuszczone na **zielono** (`[ ZGODNE Z UMOWĄ ]`), usterki i niedotrzymanie SLA na **czerwono** (`[ DEGRADACJA SLA ]`), a stany graniczne na **bursztynowo**.
       - Rozróżnienie zrzucania pakietów ICMP (Rate Limiting) na routerach szkieletowych ISP od rzeczywistej utraty pakietów na węźle docelowym (koniec fałszywych alarmów awarii).
       - Brak jakiegokolwiek nachodzenia tekstu – uporządkowane panele metryk, specyfikacja łącza i certyfikat UKE / UE 2015/2120.
   - **Moduł 2 – Raport Reklamacyjny Historii 14 Dni (`📄 RAPORT (PDF)`):**
     - Generuje gotowy dokument dowodowy do reklamacji u operatora (ISP) lub do Urzędu Komunikacji Elektronicznej (UKE).
     - Zawiera zestawienie dostępności (Uptime SLA), sumaryczny czas przerw i awarii, tabelę cykli audytowych z kolorowymi odznakami statusu, rejestr awarii trwałych (>1 min) oraz gotowy formalny wniosek reklamacyjny powołujący się na art. 106 Prawa Telekomunikacyjnego oraz Rozporządzenie PE i Rady (UE) 2015/2120.

3. **Konfigurowalne Próbkowanie i Wzmożony Tryb Nocny (Off-Peak):**
   - **Próbkowanie dzienne:** wybór interwału: 1 min, 2 min, 3 min (zalecane) lub 5 min.
   - **Wzmożone próbkowanie nocne:** zdefiniuj własne godziny (np. **23:00 – 07:00**), kiedy z sieci korzystasz mniej. W tym oknie NetProbe automatycznie zagęszcza próbkowanie (np. **co 1 minutę** lub 30 sekund), aby wyłapywać nocne prace konserwacyjne, restarty sesji i usterki operatora na nieobciążonym łączu.
   - Wskaźnik telemetryczny na żywo: `☀️ Tryb dzienny` / `🌙 Tryb nocny aktywny`.

4. **Nowy Układ Diagnostyki Tras (MTR Hop-by-Hop Accordion):**
   - Każde badanie trasy prezentowane w **1 zwięzłym wierszu podsumowania**: Data i godzina, Cel (np. 8.8.8.8), Powód testu, Liczba przeskoków oraz wynik (np. `✅ 0% STRAT` lub `⚠️ STRATA 20% NA HOP #3`).
   - Kliknięcie wiersza rozwija pełną, czytelną tabelę przeskoków:
     - Numer przeskoku (Hop #)
     - Adres IP / Reverse DNS węzła
     - % utraty pakietów (kolorowany)
     - Liczba wysłanych pakietów (Snt), Średni ping, Min, Max
     - Rola i diagnoza węzła: *Router domowy (LAN)*, *Brama dostępowa ISP*, *Węzeł szkieletowy*, *Serwer docelowy*.

5. **Przejrzysta Analiza Utraty Pakietów i Podział Incydentów:**
   - **Wyjaśnienie wykresu strat:** Każda próbka bada wysłanie 3 pakietów ICMP Echo. Jeśli wykres wskazuje 100%, oznacza to brak odpowiedzi (Timeout) od badanego celu.
   - **Podział Rejestru Zdarzeń:**
     - **🔴 Awarie trwałe (> 1 min):** Usterki trwające dłużej niż 60 sekund – bezsporny dowód do zgłoszeń reklamacyjnych u operatora ISP.
     - **⚡ Zdarzenia chwilowe (< 1 min):** Krótkie szpilki, mikro-przycięcia bufora i pojedyncze dropy pakietów.
     - **📉 Spadek prędkości (SLA):** Odnotowany spadek transferu poniżej zdefiniowanego % umowy.

6. **Wbudowana Pigułka Wiedzy & How-To:**
   - Przycisk `📘 PIGUŁKA WIEDZY` w górnym pasku.
   - Kompendium wiedzy dla użytkownika:
     - Jak interpretować wskaźniki (Ping, Jitter, Packet Loss, Mbps vs MB/s).
     - Jak czytać trasę MTR i zlokalizować, kto zawinił (LAN, ISP czy serwer gry/usługi).
     - Jak przygotować formalną reklamację zgodnie z wytycznymi UKE i Prawem Telekomunikacyjnym.
     - Dlaczego nocne testy dają najczystszy materiał dowodowy.

7. **Interaktywna Topologia Łącza (Live Pipeline):**
   - Ścieżka pakietu na żywo: `[Host]` ──► `[Router Domowy]` ──► `[Brama ISP]` ──► `[Świat (8.8.8.8)]`.
   - Każdy węzeł prezentuje aktualny ping i stan diody LED.

8. **Kalkulator SLA i Przepustowości Nominalnej:**
   - Wpisujesz wartość ze swojej umowy (np. **600 Mbps**).
   - System przelicza realną prędkość pobierania plików:
     - Teoretyczny max: **75.0 MB/s**
     - Praktyczny transfer (po odliczeniu narzutu TCP/IP): **~70.5 MB/s**
     - Szacowany czas pobierania plików: 1 GB w ~15s, 10 GB w ~2.4 min, 50 GB w ~12 min.
     - Próg degradacji: np. przy progu 70% Speedtest poniżej **420 Mbps** natychmiast rejestruje zdarzenie degradacji SLA.

9. **Pełna Responsywność Urządzeń Mobilnych (Smartfony & Tablety):**
   - Interfejs NOC automatycznie skaluje się do rozdzielczości smartfonów (od 360px), tabletów i ekranów dotykowych.
   - Pionowy pipeline topologii połączenia z dedykowanymi łącznikami transmisyjnymi.
   - Płynny 2-kolumnowy grid kafelków KPI, kafelkowy układ przycisków nagłówka oraz obsługa gestów przewijania w tabelach diagnostycznych (MTR, zdarzenia, audyty).
   - Ochrona przed niepożądanym zoomem w iOS Safari (rozmiar pól 16px).

10. **Inteligentna Rotacja MTR & Rozszerzona Pula Celów Referencyjnych:**
    - Automatyczne badania tras MTR (w cyklach 15-minutowych oraz przy awariach) rotują sekwencyjnie pomiędzy różnymi operatorami Tier-1.
    - Zasada anty-powtórzeniowa: po zbadaniu `8.8.8.8` badane są co najmniej 3 inne niezależne węzły zanim cel powróci do `8.8.8.8`.
    - Wbudowane cele diagnostyczne:
      - **8.8.8.8** – Google Public DNS (AS15169)
      - **9.9.9.9** – Quad9 DNS (AS19281)
      - **208.67.222.222** – Cisco OpenDNS (AS36692)
      - **94.140.14.14** – AdGuard DNS EU (AS39743)
      - **4.2.2.2** – Level3 / Lumen Global Transit (AS3356)

11. **Retencja danych: 14 Dni (Zero Disk Bloat):**
    - Historia jest przechowywana przez maksymalnie 14 dni.
    - Starsze próbki są usuwane w tle, a plik WAL jest ucinany (`PRAGMA wal_checkpoint(TRUNCATE)`), by nie zapychać dysku SSD terminala.

---

## 🚀 Uruchomienie w Dockerze (Kompilacja ze źródeł)

Wieloetapowy `Dockerfile` kompiluje statyczną binarkę Go wewnątrz kontenera i uruchamia ją na ultra-lekkim Alpine Linux:

```bash
docker compose up -d --build
```

Dostęp do panelu:
👉 **[http://localhost:44555](http://localhost:44555)**

---

## 💻 Uruchomienie bezpośrednio na Linuxie / Terminalu

```bash
# Kompilacja ze źródeł:
go build -ldflags="-s -w" -o netprobe ./cmd/netprobe

# Uruchomienie (wymaga uprawnień do pakietów ICMP raw socket):
sudo ./netprobe
```

Panel otworzy się na porcie **44555**.
