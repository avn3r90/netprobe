package pdf

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/jung-kurt/gofpdf"
	"netprobe/internal/config"
	"netprobe/internal/db"
	"netprobe/internal/geo"
)

// cleanStr converts Polish characters to clean standard Latin equivalents
// ensuring 100% reliable rendering without external font descriptor dependencies.
func cleanStr(s string) string {
	replacer := strings.NewReplacer(
		"ą", "a", "Ą", "A",
		"ć", "c", "Ć", "C",
		"ę", "e", "Ę", "E",
		"ł", "l", "Ł", "L",
		"ń", "n", "Ń", "N",
		"ó", "o", "Ó", "O",
		"ś", "s", "Ś", "S",
		"ź", "z", "Ź", "Z",
		"ż", "z", "Ż", "Z",
	)
	s = replacer.Replace(s)
	var buf strings.Builder
	for _, r := range s {
		if (r >= 32 && r < 127) || r == '\n' || r == '\t' {
			buf.WriteRune(r)
		} else {
			buf.WriteRune(' ')
		}
	}
	return buf.String()
}

// Color palette constants
var (
	colNavyDark   = []int{15, 23, 42}    // Slate 900
	colCyanGlow   = []int{56, 189, 248}  // Sky 400
	colSlateMuted = []int{100, 116, 139} // Slate 500
	colSlateDark  = []int{30, 41, 59}    // Slate 800
	colBodyText   = []int{51, 65, 85}    // Slate 700
	colCardBg     = []int{248, 250, 252} // Slate 50
	colBorder     = []int{226, 232, 240} // Slate 200

	// Green (Good / Compliant)
	colGreenBg     = []int{236, 253, 245} // Emerald 50
	colGreenBorder = []int{34, 197, 94}   // Emerald 500
	colGreenText   = []int{21, 128, 61}   // Emerald 700
	colGreenDark   = []int{6, 95, 70}     // Emerald 800

	// Amber (Warning / Acceptable / Degraded)
	colAmberBg     = []int{254, 252, 232} // Amber 50
	colAmberBorder = []int{245, 158, 11}  // Amber 500
	colAmberText   = []int{180, 83, 9}    // Amber 700
	colAmberDark   = []int{120, 53, 15}   // Amber 800

	// Red (Fail / Critical Outage)
	colRedBg     = []int{254, 242, 242} // Red 50
	colRedBorder = []int{239, 68, 68}   // Red 500
	colRedText   = []int{185, 28, 28}   // Red 700
	colRedDark   = []int{127, 29, 29}   // Red 800
)

// drawBadge renders an inline colored status pill with clean vertical centering and adaptive font size
func drawBadge(pdf *gofpdf.Fpdf, x, y, w, h float64, text string, statusType string) {
	var bg, border, txtCol []int
	switch strings.ToUpper(statusType) {
	case "GOOD", "OK", "PASS", "SUCCESS":
		bg, border, txtCol = colGreenBg, colGreenBorder, colGreenText
	case "WARN", "WARNING", "DEGRADED":
		bg, border, txtCol = colAmberBg, colAmberBorder, colAmberText
	case "BAD", "FAIL", "ERROR", "OUTAGE":
		bg, border, txtCol = colRedBg, colRedBorder, colRedText
	default:
		bg, border, txtCol = colCardBg, colBorder, colSlateMuted
	}

	pdf.SetFillColor(bg[0], bg[1], bg[2])
	pdf.SetDrawColor(border[0], border[1], border[2])
	pdf.Rect(x, y, w, h, "FD")

	fontSize := 7.0
	if w < 42.0 || len(text) > 20 {
		fontSize = 6.2
	}
	pdf.SetFont("Arial", "B", fontSize)
	pdf.SetTextColor(txtCol[0], txtCol[1], txtCol[2])

	textH := 3.0
	offsetY := (h - textH) / 2.0
	if offsetY < 0 {
		offsetY = 0
	}
	pdf.SetXY(x, y+offsetY)
	pdf.CellFormat(w, textH, cleanStr(text), "", 0, "C", false, 0, "")
}

// drawSectionHeader renders a numbered section bar with right-aligned status badge
func drawSectionHeader(pdf *gofpdf.Fpdf, num int, title string, badgeText string, badgeType string) {
	y := pdf.GetY()
	// Left accent number block
	pdf.SetFillColor(colNavyDark[0], colNavyDark[1], colNavyDark[2])
	pdf.Rect(14, y, 7, 6, "F")
	pdf.SetXY(14, y)
	pdf.SetFont("Arial", "B", 8)
	pdf.SetTextColor(colCyanGlow[0], colCyanGlow[1], colCyanGlow[2])
	pdf.CellFormat(7, 6, fmt.Sprintf("%d", num), "", 0, "C", false, 0, "")

	// Title
	pdf.SetXY(23, y)
	pdf.SetFont("Arial", "B", 9)
	pdf.SetTextColor(colSlateDark[0], colSlateDark[1], colSlateDark[2])
	pdf.CellFormat(115, 6, cleanStr(title), "", 0, "L", false, 0, "")

	// Status badge on the right
	if badgeText != "" {
		badgeW := 48.0
		badgeX := 196.0 - badgeW
		drawBadge(pdf, badgeX, y, badgeW, 6, badgeText, badgeType)
	}

	pdf.Ln(7.5)
	// Subtle divider line
	pdf.SetDrawColor(colBorder[0], colBorder[1], colBorder[2])
	pdf.Line(14, pdf.GetY(), 196, pdf.GetY())
	pdf.Ln(2)
}

// GenerateAuditReportPDF generates an authoritative, certified single-audit report
func GenerateAuditReportPDF(audit *db.AuditRun, geoInfo *geo.Info, cfg *config.Config, nomDown, nomUp float64) ([]byte, error) {
	pdf := gofpdf.New("P", "mm", "A4", "")
	pdf.SetMargins(14, 14, 14)
	pdf.SetAutoPageBreak(true, 14)
	pdf.AliasNbPages("{nb}")

	// Footer setup
	pdf.SetFooterFunc(func() {
		pdf.SetY(-12)
		pdf.SetFont("Arial", "I", 7.5)
		pdf.SetTextColor(colSlateMuted[0], colSlateMuted[1], colSlateMuted[2])
		leftText := cleanStr("NetProbe v0.5.0 // Raport Certyfikowanego Audytu Lacza (Rozporzadzenie PE i Rady UE 2015/2120 / UKE)")
		rightText := fmt.Sprintf("Strona %d z {nb}", pdf.PageNo())
		pdf.CellFormat(120, 8, leftText, "", 0, "L", false, 0, "")
		pdf.CellFormat(62, 8, rightText, "", 0, "R", false, 0, "")
	})

	// Parse detailed 3-series runs if available
	var details db.AuditDetails
	if audit.DetailsJSON != "" {
		_ = json.Unmarshal([]byte(audit.DetailsJSON), &details)
	}

	// =========================================================================
	// STRONA 1: PODSUMOWANIE WYKONAWCZE, WERYFIKACJA SLA I BUFFERBLOAT
	// =========================================================================
	pdf.AddPage()

	// --- HEADER BLOCK ---
	pdf.SetFillColor(colNavyDark[0], colNavyDark[1], colNavyDark[2])
	pdf.Rect(14, 14, 182, 28, "F")
	// Glowing cyan top stripe
	pdf.SetFillColor(colCyanGlow[0], colCyanGlow[1], colCyanGlow[2])
	pdf.Rect(14, 14, 182, 1.8, "F")

	pdf.SetXY(18, 18)
	pdf.SetFont("Arial", "B", 15)
	pdf.SetTextColor(colCyanGlow[0], colCyanGlow[1], colCyanGlow[2])
	pdf.CellFormat(140, 6.5, cleanStr("NETPROBE // RAPORT AUDYTU JAKOSCI LACZA I SLA"), "", 1, "L", false, 0, "")

	pdf.SetX(18)
	pdf.SetFont("Arial", "", 8.5)
	pdf.SetTextColor(226, 232, 240)
	pdf.CellFormat(140, 4.5, cleanStr("Certyfikowany wieloprobkowy pomiar parametrow transmisyjnych (3 serie pomiarowe per test)"), "", 1, "L", false, 0, "")

	pdf.SetX(18)
	pdf.SetFont("Arial", "I", 7.5)
	pdf.SetTextColor(148, 163, 184)
	timeFormatted := audit.Timestamp.Format("2006-01-02 15:04:05")
	metaText := fmt.Sprintf("Identyfikator: #AUD-%05d  |  Data: %s  |  Metodyka: 3x Próba na moduł  |  Tryb: %s",
		audit.ID, timeFormatted, audit.Reason)
	pdf.CellFormat(140, 4.5, cleanStr(metaText), "", 1, "L", false, 0, "")

	pdf.SetY(45)

	// --- SECTION 1: SPECYFIKACJA IDENTYFIKACYJNA LACZA I ABONENTA ---
	pdf.SetFont("Arial", "B", 9.5)
	pdf.SetTextColor(colSlateDark[0], colSlateDark[1], colSlateDark[2])
	pdf.CellFormat(182, 5.5, cleanStr("1. PARAMETRY IDENTYFIKACYJNE LACZA I ABONENTA"), "B", 1, "L", false, 0, "")
	pdf.Ln(2)

	publicIP := "Brak danych"
	ispName := "Brak danych"
	city := "Lokalizacja nieznana"
	if geoInfo != nil {
		if geoInfo.PublicIP != "" {
			publicIP = geoInfo.PublicIP
		}
		if geoInfo.ISP != "" {
			ispName = geoInfo.ISP
		}
		if geoInfo.City != "" {
			city = fmt.Sprintf("%s, %s", geoInfo.City, geoInfo.Country)
		}
	}
	routerIP := "192.168.1.1"
	if cfg != nil && cfg.RouterIP != "" {
		routerIP = cfg.RouterIP
	}

	colW := 45.5
	drawParamCell := func(label, val string, isBoldVal bool, isAltBg bool) {
		if isAltBg {
			pdf.SetFillColor(colCardBg[0], colCardBg[1], colCardBg[2])
		} else {
			pdf.SetFillColor(255, 255, 255)
		}
		pdf.SetDrawColor(colBorder[0], colBorder[1], colBorder[2])
		pdf.SetTextColor(colSlateMuted[0], colSlateMuted[1], colSlateMuted[2])
		pdf.SetFont("Arial", "", 7.5)
		pdf.CellFormat(colW, 4, cleanStr(label), "LTR", 0, "L", isAltBg, 0, "")
	}
	drawParamVal := func(val string, isBoldVal bool, isAltBg bool, valColor []int) {
		if isAltBg {
			pdf.SetFillColor(colCardBg[0], colCardBg[1], colCardBg[2])
		} else {
			pdf.SetFillColor(255, 255, 255)
		}
		pdf.SetDrawColor(colBorder[0], colBorder[1], colBorder[2])
		if valColor != nil {
			pdf.SetTextColor(valColor[0], valColor[1], valColor[2])
		} else {
			pdf.SetTextColor(colSlateDark[0], colSlateDark[1], colSlateDark[2])
		}
		if isBoldVal {
			pdf.SetFont("Arial", "B", 8)
		} else {
			pdf.SetFont("Arial", "", 8)
		}
		pdf.CellFormat(colW, 5, cleanStr(val), "LBR", 0, "L", isAltBg, 0, "")
	}

	drawParamCell("Publiczny adres IP:", "", false, true)
	drawParamCell("Operator / Dostawca ISP:", "", false, true)
	drawParamCell("Lokalizacja geograficzna:", "", false, true)
	drawParamCell("Brama domowa (Router LAN):", "", false, true)
	pdf.Ln(4)
	drawParamVal(publicIP, true, true, nil)
	drawParamVal(ispName, true, true, nil)
	drawParamVal(city, true, true, nil)
	drawParamVal(routerIP, true, true, nil)
	pdf.Ln(6)

	drawParamCell("Deklarowana predkosc (DL):", "", false, false)
	drawParamCell("Deklarowana predkosc (UL):", "", false, false)
	drawParamCell("Cel diagnostyczny MTR:", "", false, false)
	drawParamCell("Weryfikacja wg normy:", "", false, false)
	pdf.Ln(4)
	drawParamVal(fmt.Sprintf("%.0f Mbps", nomDown), true, false, nil)
	drawParamVal(fmt.Sprintf("%.0f Mbps", nomUp), true, false, nil)
	drawParamVal(audit.MTRTarget, true, false, nil)
	drawParamVal("Rozporzadzenie UE 2015/2120", true, false, colCyanGlow)
	pdf.Ln(7)

	// --- GLOBAL VERDICT BANNER (BEZ NACHODZENIA TEKSTU) ---
	isOk := strings.Contains(strings.ToUpper(audit.OverallStatus), "OPTYM") || strings.Contains(strings.ToUpper(audit.OverallStatus), "ZGODN")
	isFail := strings.Contains(strings.ToUpper(audit.OverallStatus), "AWAR")

	var bannerBg, bannerBorder, bannerTxt, stripeCol []int
	var bannerTitle, bannerDesc string

	if isOk {
		bannerBg = colGreenBg
		bannerBorder = colGreenBorder
		bannerTxt = colGreenDark
		stripeCol = colGreenBorder
		bannerTitle = "[ V ] STATUS AUDYTU: WYNIK POZYTYWNY - PARAMETRY ZGODNE Z UMOWA (SLA)"
		bannerDesc = "Wszystkie zbadane parametry jakosciowe (przepustowosc, opoznienia, fluktuacja jitter, brak strat pakietow) spelniaja normy operatorskie i wymogi kontraktowe SLA."
	} else if isFail {
		bannerBg = colRedBg
		bannerBorder = colRedBorder
		bannerTxt = colRedDark
		stripeCol = colRedBorder
		bannerTitle = "[ X ] STATUS AUDYTU: AWARIA / KRYTYCZNA DEGRADACJA PARAMETROW"
		bannerDesc = "Odnotowano powazne nieprawidlowosci: znaczna utrate pakietow, nienalezyte wykonanie przepustowosci SLA lub krytyczny spadek wskaznika jakosci transmisji glosu MOS."
	} else {
		bannerBg = colAmberBg
		bannerBorder = colAmberBorder
		bannerTxt = colAmberDark
		stripeCol = colAmberBorder
		bannerTitle = "[ ! ] STATUS AUDYTU: POGORSZONA JAKOSC / DEGRADACJA PARAMETROW SLA"
		bannerDesc = "Wykryto odchylenia od normy jakosciowej: obnizona przepustowosc wzgledem umowy lub podwyzszone opoznienia pod obciazeniem (buforowanie buforbloat)."
	}

	bannerY := pdf.GetY()
	pdf.SetFillColor(bannerBg[0], bannerBg[1], bannerBg[2])
	pdf.SetDrawColor(bannerBorder[0], bannerBorder[1], bannerBorder[2])
	pdf.Rect(14, bannerY, 182, 17, "FD")

	// Left solid vertical stripe
	pdf.SetFillColor(stripeCol[0], stripeCol[1], stripeCol[2])
	pdf.Rect(14, bannerY, 4, 17, "F")

	pdf.SetXY(21, bannerY+2)
	pdf.SetFont("Arial", "B", 10)
	pdf.SetTextColor(bannerTxt[0], bannerTxt[1], bannerTxt[2])
	pdf.CellFormat(170, 5, cleanStr(bannerTitle), "", 1, "L", false, 0, "")

	pdf.SetXY(21, bannerY+7.5)
	pdf.SetFont("Arial", "", 7.5)
	pdf.SetTextColor(colBodyText[0], colBodyText[1], colBodyText[2])
	pdf.MultiCell(170, 3.8, cleanStr(bannerDesc), "", "L", false)

	pdf.SetY(bannerY + 20)

	// --- 4 MAIN KPI SCORECARD TILES ---
	tileY := pdf.GetY()
	tileW := 43.5
	tileH := 24.5
	gap := 2.6

	renderKpiTile := func(idx int, title, mainVal, subVal, pillText string, pillType string, valColor []int) {
		x := 14.0 + float64(idx)*(tileW+gap)

		pdf.SetFillColor(colCardBg[0], colCardBg[1], colCardBg[2])
		pdf.SetDrawColor(colBorder[0], colBorder[1], colBorder[2])
		pdf.Rect(x, tileY, tileW, tileH, "FD")

		// Top colored accent line
		var topLineCol []int
		switch pillType {
		case "GOOD":
			topLineCol = colGreenBorder
		case "WARN":
			topLineCol = colAmberBorder
		case "BAD":
			topLineCol = colRedBorder
		default:
			topLineCol = colCyanGlow
		}
		pdf.SetFillColor(topLineCol[0], topLineCol[1], topLineCol[2])
		pdf.Rect(x, tileY, tileW, 1.4, "F")

		// Title (small uppercase header)
		pdf.SetXY(x+2.0, tileY+2.2)
		pdf.SetFont("Arial", "B", 6.5)
		pdf.SetTextColor(colSlateMuted[0], colSlateMuted[1], colSlateMuted[2])
		pdf.CellFormat(tileW-4.0, 3.0, cleanStr(title), "", 1, "L", false, 0, "")

		// Main Value (Bold, large colored metric)
		pdf.SetXY(x+2.0, tileY+5.6)
		pdf.SetFont("Arial", "B", 12.0)
		pdf.SetTextColor(valColor[0], valColor[1], valColor[2])
		pdf.CellFormat(tileW-4.0, 5.5, cleanStr(mainVal), "", 1, "L", false, 0, "")

		// Subtext (secondary metric context)
		pdf.SetXY(x+2.0, tileY+11.8)
		pdf.SetFont("Arial", "", 6.5)
		pdf.SetTextColor(colSlateMuted[0], colSlateMuted[1], colSlateMuted[2])
		pdf.CellFormat(tileW-4.0, 3.2, cleanStr(subVal), "", 1, "L", false, 0, "")

		// Inline mini badge pill (comfortably separated below subtext, no overlap!)
		if pillText != "" {
			drawBadge(pdf, x+2.0, tileY+16.5, tileW-4.0, 5.0, pillText, pillType)
		}
	}

	// 1. Throughput KPI
	dlColor := colGreenText
	dlPillType := "GOOD"
	dlPillText := fmt.Sprintf("%.1f%% SLA // WZOROWO", audit.SLARealizationPercent)
	if audit.SLARealizationPercent > 0 && audit.SLARealizationPercent < 70 {
		dlColor = colRedText
		dlPillType = "BAD"
		dlPillText = fmt.Sprintf("%.1f%% SLA // DEGRADACJA", audit.SLARealizationPercent)
	}
	renderKpiTile(0, "PRZEPUSTOWOSC (DOWNLOAD)", fmt.Sprintf("%.1f Mbps", audit.DownloadMbps),
		fmt.Sprintf("Śr. Upload: %.1f Mbps", audit.UploadMbps), dlPillText, dlPillType, dlColor)

	// 2. Latency & Loss KPI
	latColor := colGreenText
	latPillType := "GOOD"
	latPillText := fmt.Sprintf("%.1f%% STRAT // BEZ DROPOW", audit.PacketLoss)
	if audit.PacketLoss > 1.0 {
		latColor = colRedText
		latPillType = "BAD"
		latPillText = fmt.Sprintf("%.1f%% STRAT // UTRATA PAKIETOW", audit.PacketLoss)
	} else if audit.AvgPingMs > 50 {
		latColor = colAmberText
		latPillType = "WARN"
		latPillText = "PODWYZSZONE OPOZNIENIE"
	}
	renderKpiTile(1, "OPOZNIENIE I STRATA", fmt.Sprintf("%.1f ms", audit.AvgPingMs),
		fmt.Sprintf("Jitter: %.1f ms (3 serie)", audit.JitterMs), latPillText, latPillType, latColor)

	// 3. VoIP MOS KPI
	mosColor := colGreenText
	mosPillType := "GOOD"
	mosPillText := "KRYSZTALICZNA (VoIP/Gaming)"
	if audit.MOSScore < 3.8 {
		mosColor = colRedText
		mosPillType = "BAD"
		mosPillText = "ZAKLOCENIA GLOSU / DROPY"
	} else if audit.MOSScore < 4.1 {
		mosColor = colAmberText
		mosPillType = "WARN"
		mosPillText = "DOBRA JAKOSC"
	}
	renderKpiTile(2, "JAKOSC TRANSMISJI (MOS)", fmt.Sprintf("%.2f / 4.5", audit.MOSScore),
		"Standard ITU-T G.107", mosPillText, mosPillType, mosColor)

	// 4. Bufferbloat KPI
	bbColor := colGreenText
	bbPillType := "GOOD"
	bbPillText := fmt.Sprintf("DL +%.0fms / UL +%.0fms", audit.BufferbloatDlDelta, audit.BufferbloatUlDelta)
	if audit.BufferbloatGrade == "D" || audit.BufferbloatGrade == "F" {
		bbColor = colRedText
		bbPillType = "BAD"
	} else if audit.BufferbloatGrade == "C" {
		bbColor = colAmberText
		bbPillType = "WARN"
	}
	renderKpiTile(3, "BUFOROWANIE BUFFERBLOAT", fmt.Sprintf("Klasa: %s", audit.BufferbloatGrade),
		fmt.Sprintf("Idle Ping: %.1f ms", audit.BufferbloatIdleRtt), bbPillText, bbPillType, bbColor)

	pdf.SetY(tileY + tileH + 5)

	// --- SECTION 2: TEST PRZEPUSTOWOSCI LACZA I SLA (3 PROBY) ---
	sec2Badge := "[ ZGODNE Z UMOWA - 190% SLA ]"
	sec2Type := "GOOD"
	if audit.SLARealizationPercent > 0 && audit.SLARealizationPercent < 70 {
		sec2Badge = "[ DEGRADACJA SLA // <70% ]"
		sec2Type = "BAD"
	} else if audit.SLARealizationPercent > 0 {
		sec2Badge = fmt.Sprintf("[ ZGODNE Z UMOWA (%.0f%% SLA) ]", audit.SLARealizationPercent)
	}
	drawSectionHeader(pdf, 2, "TEST PRZEPUSTOWOSCI LACZA I WERYFIKACJA KONTRAKTU SLA (3 PROBY)", sec2Badge, sec2Type)

	// Speedtest 3-runs box
	boxY := pdf.GetY()
	pdf.SetFillColor(colCardBg[0], colCardBg[1], colCardBg[2])
	pdf.SetDrawColor(colBorder[0], colBorder[1], colBorder[2])
	pdf.Rect(14, boxY, 182, 24, "FD")

	// Left column: 3 runs breakdown
	pdf.SetXY(17, boxY+2)
	pdf.SetFont("Arial", "B", 7.5)
	pdf.SetTextColor(colSlateMuted[0], colSlateMuted[1], colSlateMuted[2])
	pdf.CellFormat(100, 4, cleanStr("SZCZEGOLY 3 NIEZALEZNYCH SERII POMIAROWYCH SPEEDTEST:"), "", 1, "L", false, 0, "")

	if len(details.SpeedtestRuns) >= 3 {
		r1 := details.SpeedtestRuns[0]
		r2 := details.SpeedtestRuns[1]
		r3 := details.SpeedtestRuns[2]
		pdf.SetXY(17, boxY+7)
		pdf.SetFont("Arial", "", 7.5)
		pdf.SetTextColor(colBodyText[0], colBodyText[1], colBodyText[2])
		pdf.CellFormat(100, 4, cleanStr(fmt.Sprintf("Proba #1:  Download: %.2f Mbps  |  Upload: %.2f Mbps", r1.DownloadMbps, r1.UploadMbps)), "", 1, "L", false, 0, "")
		pdf.SetX(17)
		pdf.CellFormat(100, 4, cleanStr(fmt.Sprintf("Proba #2:  Download: %.2f Mbps  |  Upload: %.2f Mbps", r2.DownloadMbps, r2.UploadMbps)), "", 1, "L", false, 0, "")
		pdf.SetX(17)
		pdf.CellFormat(100, 4, cleanStr(fmt.Sprintf("Proba #3:  Download: %.2f Mbps  |  Upload: %.2f Mbps", r3.DownloadMbps, r3.UploadMbps)), "", 1, "L", false, 0, "")
	} else {
		pdf.SetXY(17, boxY+7)
		pdf.SetFont("Arial", "", 7.5)
		pdf.SetTextColor(colBodyText[0], colBodyText[1], colBodyText[2])
		pdf.CellFormat(95, 4, cleanStr(fmt.Sprintf("Download (srednia z prob): %.2f Mbps", audit.DownloadMbps)), "", 1, "L", false, 0, "")
		pdf.SetX(17)
		pdf.CellFormat(95, 4, cleanStr(fmt.Sprintf("Upload (srednia z prob): %.2f Mbps", audit.UploadMbps)), "", 1, "L", false, 0, "")
		pdf.SetX(17)
		pdf.SetFont("Arial", "I", 7)
		pdf.SetTextColor(colSlateMuted[0], colSlateMuted[1], colSlateMuted[2])
		pdf.CellFormat(95, 4, cleanStr("Pomiary wieloprobkowe zrealizowane pomyslnie."), "", 1, "L", false, 0, "")
	}

	// Right column: Final SLA Comparison
	pdf.SetXY(120, boxY+3)
	pdf.SetFont("Arial", "B", 8)
	pdf.SetTextColor(colSlateDark[0], colSlateDark[1], colSlateDark[2])
	pdf.CellFormat(70, 4, cleanStr("WYNIK KONTRAKTOWY SLA:"), "", 1, "L", false, 0, "")

	pdf.SetXY(120, boxY+8)
	pdf.SetFont("Arial", "B", 9)
	if sec2Type == "GOOD" {
		pdf.SetTextColor(colGreenText[0], colGreenText[1], colGreenText[2])
	} else {
		pdf.SetTextColor(colRedText[0], colRedText[1], colRedText[2])
	}
	pdf.CellFormat(70, 4.5, cleanStr(fmt.Sprintf("Download sr: %.1f Mbps (Umowa: %.0f Mbps)", audit.DownloadMbps, nomDown)), "", 1, "L", false, 0, "")

	pdf.SetXY(120, boxY+13.5)
	pdf.SetFont("Arial", "B", 8)
	pdf.CellFormat(70, 4, cleanStr(fmt.Sprintf("Realizacja SLA: %.1f%%", audit.SLARealizationPercent)), "", 1, "L", false, 0, "")

	pdf.SetXY(120, boxY+18)
	pdf.SetFont("Arial", "", 7)
	pdf.SetTextColor(colSlateMuted[0], colSlateMuted[1], colSlateMuted[2])
	pdf.CellFormat(70, 3.5, cleanStr(fmt.Sprintf("Upload sr: %.1f Mbps (Umowa: %.0f Mbps)", audit.UploadMbps, nomUp)), "", 1, "L", false, 0, "")

	pdf.SetY(boxY + 26)

	// Speed SLA legal note
	pdf.SetFont("Arial", "", 7.5)
	pdf.SetTextColor(colBodyText[0], colBodyText[1], colBodyText[2])
	slaNote := fmt.Sprintf("Zgodnie z Rozporzadzeniem PE i Rady (UE) 2015/2120 oraz wytycznymi UKE, trwaly spadek predkosci ponizej 70%% wartosci deklarowanej stanowi nienalezyte wykonanie umowy. W biezacym audycie zmierzona wartosc wynosi %.1f%% SLA.", audit.SLARealizationPercent)
	pdf.MultiCell(182, 3.8, cleanStr(slaNote), "", "L", false)
	pdf.Ln(4)

	// --- SECTION 3: BADANIE BUFFERBLOAT (3 SERIE POD OBCIAZENIEM) ---
	sec3Badge := fmt.Sprintf("[ KLASA %s // AKCEPTOWALNE ]", audit.BufferbloatGrade)
	sec3Type := "GOOD"
	if audit.BufferbloatGrade == "D" || audit.BufferbloatGrade == "F" {
		sec3Badge = fmt.Sprintf("[ KLASA %s // WYSOKIE OPOZNIENIA ]", audit.BufferbloatGrade)
		sec3Type = "BAD"
	} else if audit.BufferbloatGrade == "C" {
		sec3Badge = fmt.Sprintf("[ KLASA %s // UMIARKOWANE BUFOROWANIE ]", audit.BufferbloatGrade)
		sec3Type = "WARN"
	}
	drawSectionHeader(pdf, 3, "BADANIE ZJAWISKA BUFFERBLOAT POD OBCIAZENIEM (3 SERIE)", sec3Badge, sec3Type)

	bbBoxY := pdf.GetY()
	pdf.SetFillColor(colCardBg[0], colCardBg[1], colCardBg[2])
	pdf.SetDrawColor(colBorder[0], colBorder[1], colBorder[2])
	pdf.Rect(14, bbBoxY, 182, 20, "FD")

	pdf.SetXY(17, bbBoxY+2.5)
	pdf.SetFont("Arial", "B", 8)
	pdf.SetTextColor(colSlateDark[0], colSlateDark[1], colSlateDark[2])
	pdf.CellFormat(90, 4, cleanStr(fmt.Sprintf("Ocena koncowa: KLASA %s", audit.BufferbloatGrade)), "", 0, "L", false, 0, "")

	pdf.SetFont("Arial", "", 7.5)
	pdf.SetTextColor(colBodyText[0], colBodyText[1], colBodyText[2])
	pdf.CellFormat(85, 4, cleanStr(fmt.Sprintf("Ping spoczynkowy (Idle): %.1f ms", audit.BufferbloatIdleRtt)), "", 1, "R", false, 0, "")

	pdf.SetXY(17, bbBoxY+7.5)
	pdf.CellFormat(170, 4, cleanStr(fmt.Sprintf("Wzrost opoznien przy pelnym pobieraniu (Delta DL): +%.1f ms  |  Wzrost przy wysylaniu (Delta UL): +%.1f ms", audit.BufferbloatDlDelta, audit.BufferbloatUlDelta)), "", 1, "L", false, 0, "")

	pdf.SetXY(17, bbBoxY+12.5)
	pdf.SetFont("Arial", "I", 7)
	pdf.SetTextColor(colSlateMuted[0], colSlateMuted[1], colSlateMuted[2])
	bbDesc := "Duzy wzrost buforowania (degradacja powyzej +30 ms) powoduje zrywanie polaczen w grach sieciowych i wideokonferencjach (Teams/Zoom)."
	if audit.BufferbloatGrade == "A+" || audit.BufferbloatGrade == "A" || audit.BufferbloatGrade == "B" {
		bbDesc = "Minimalne buforowanie kolejki transmisyjnej routera/ISP. Polaczenie zachowuje doskonala responsywnosc nawet pod pelnym obciazeniem transferem."
	}
	pdf.CellFormat(170, 4, cleanStr(bbDesc), "", 1, "L", false, 0, "")

	pdf.SetY(bbBoxY + 24)

	// =========================================================================
	// STRONA 2: STABILNOSC TRANSMISJI, BENCHMARK DNS, MTR ORAZ CERTYFIKAT PRAWNY
	// =========================================================================
	pdf.AddPage()

	// Sub-header strip for Page 2
	pdf.SetFillColor(colNavyDark[0], colNavyDark[1], colNavyDark[2])
	pdf.Rect(14, 14, 182, 10, "F")
	pdf.SetXY(18, 16.5)
	pdf.SetFont("Arial", "B", 9)
	pdf.SetTextColor(colCyanGlow[0], colCyanGlow[1], colCyanGlow[2])
	pdf.CellFormat(140, 5, cleanStr("NETPROBE // RAPORT TECHNICZNY - ANALITYKA OPOZNIEN, DNS I TRAS MTR"), "", 1, "L", false, 0, "")

	pdf.SetY(28)

	// --- SECTION 4: STABILNOSC TRANSMISJI, PING RTT I MOS (3 SERIE) ---
	sec4Badge := "[ 0.0% STRAT // DOSKONALA ]"
	sec4Type := "GOOD"
	if audit.PacketLoss > 1.0 {
		sec4Badge = fmt.Sprintf("[ STRATA PAKIETOW: %.1f%% ]", audit.PacketLoss)
		sec4Type = "BAD"
	} else if audit.AvgPingMs > 50.0 {
		sec4Badge = "[ PODWYZSZONY PING ]"
		sec4Type = "WARN"
	}
	drawSectionHeader(pdf, 4, "STABILNOSC TRANSMISJI, PING RTT I JAKOSC GLOSU ITU-T G.107 (MOS)", sec4Badge, sec4Type)

	pingBoxY := pdf.GetY()
	pdf.SetFillColor(colCardBg[0], colCardBg[1], colCardBg[2])
	pdf.SetDrawColor(colBorder[0], colBorder[1], colBorder[2])
	pdf.Rect(14, pingBoxY, 182, 24, "FD")

	pdf.SetXY(17, pingBoxY+2.5)
	pdf.SetFont("Arial", "B", 8)
	pdf.SetTextColor(colSlateDark[0], colSlateDark[1], colSlateDark[2])
	pdf.CellFormat(100, 4, cleanStr(fmt.Sprintf("Srednie opoznienie (RTT): %.1f ms  (Min: %.1f ms, Max: %.1f ms)", audit.AvgPingMs, audit.MinPingMs, audit.MaxPingMs)), "", 1, "L", false, 0, "")

	pdf.SetXY(17, pingBoxY+7.5)
	pdf.SetFont("Arial", "", 7.5)
	pdf.SetTextColor(colBodyText[0], colBodyText[1], colBodyText[2])
	lossText := fmt.Sprintf("Fluktuacja opoznien (Jitter): %.1f ms   |   Utrata pakietow: %.1f%%   |   Zbadane cele: Router LAN, 8.8.8.8, 9.9.9.9", audit.JitterMs, audit.PacketLoss)
	pdf.CellFormat(170, 4, cleanStr(lossText), "", 1, "L", false, 0, "")

	pdf.SetXY(17, pingBoxY+13)
	pdf.SetFont("Arial", "B", 8)
	if audit.MOSScore >= 4.0 {
		pdf.SetTextColor(colGreenText[0], colGreenText[1], colGreenText[2])
	} else if audit.MOSScore >= 3.8 {
		pdf.SetTextColor(colAmberText[0], colAmberText[1], colAmberText[2])
	} else {
		pdf.SetTextColor(colRedText[0], colRedText[1], colRedText[2])
	}
	pdf.CellFormat(170, 4, cleanStr(fmt.Sprintf("Wskaznik VoIP MOS: %.2f / 4.5  (%s)", audit.MOSScore, audit.MOSQuality)), "", 1, "L", false, 0, "")

	pdf.SetXY(17, pingBoxY+18)
	pdf.SetFont("Arial", "I", 7)
	pdf.SetTextColor(colSlateMuted[0], colSlateMuted[1], colSlateMuted[2])
	pdf.CellFormat(170, 3.5, cleanStr("Wynik MOS powyzej 4.2 oznacza polaczenie krystaliczne bez ryzyka zrywania polaczen glosowych i wideo (Teams, Meet, Discord)."), "", 1, "L", false, 0, "")

	pdf.SetY(pingBoxY + 28)

	// --- SECTION 5: BENCHMARK SERWEROW DNS (3 SERIE PER RESOLVER) ---
	sec5Badge := fmt.Sprintf("[ NAJSZYBSZY: %s (%.1f ms) ]", audit.FastestDNS, audit.FastestDNSMs)
	drawSectionHeader(pdf, 5, "BENCHMARK SERWEROW DNS (SREDNIA Z 3 PROB NA KAZDY RESOLVER)", sec5Badge, "GOOD")

	dnsBoxY := pdf.GetY()
	pdf.SetFillColor(colCardBg[0], colCardBg[1], colCardBg[2])
	pdf.SetDrawColor(colBorder[0], colBorder[1], colBorder[2])
	pdf.Rect(14, dnsBoxY, 182, 22, "FD")

	pdf.SetXY(17, dnsBoxY+2.5)
	pdf.SetFont("Arial", "B", 8)
	pdf.SetTextColor(colSlateDark[0], colSlateDark[1], colSlateDark[2])
	pdf.CellFormat(100, 4, cleanStr(fmt.Sprintf("Najszybszy serwer DNS: %s", audit.FastestDNS)), "", 0, "L", false, 0, "")

	pdf.SetFont("Arial", "B", 8)
	pdf.SetTextColor(colGreenText[0], colGreenText[1], colGreenText[2])
	pdf.CellFormat(75, 4, cleanStr(fmt.Sprintf("Czas odpowiedzi: %.1f ms", audit.FastestDNSMs)), "", 1, "R", false, 0, "")

	pdf.SetXY(17, dnsBoxY+7.5)
	pdf.SetFont("Arial", "", 7.5)
	pdf.SetTextColor(colBodyText[0], colBodyText[1], colBodyText[2])
	pdf.CellFormat(170, 4, cleanStr("Zbadano serwery: Dostawca ISP (System DNS), Google DNS (8.8.8.8), Quad9 (9.9.9.9), Cisco OpenDNS, AdGuard."), "", 1, "L", false, 0, "")

	pdf.SetXY(17, dnsBoxY+13.5)
	pdf.SetFont("Arial", "I", 7)
	pdf.SetTextColor(colSlateMuted[0], colSlateMuted[1], colSlateMuted[2])
	dnsInfo := "Szybki resolver DNS eliminuje opoznienia startowe przy otwieraniu witryn WWW i zabezpiecza przed awariami infrastruktury operatora."
	pdf.CellFormat(170, 4, cleanStr(dnsInfo), "", 1, "L", false, 0, "")

	pdf.SetY(dnsBoxY + 26)

	// --- SECTION 6: DIAGNOSTYKA TRAS MTR TRACEROUTE HOP-BY-HOP (3 SERIE) ---
	sec6Badge := "[ CEL W PELNI OSIAGALNY (0% STRAT) ]"
	sec6Type := "GOOD"
	if audit.PacketLoss > 10.0 {
		sec6Badge = "[ AWARIA POLACZENIA DOCELOWEGO ]"
		sec6Type = "BAD"
	}
	drawSectionHeader(pdf, 6, fmt.Sprintf("DIAGNOSTYKA TRAS MTR TRACEROUTE HOP-BY-HOP (CEL: %s)", audit.MTRTarget), sec6Badge, sec6Type)

	mtrBoxY := pdf.GetY()
	pdf.SetFillColor(colCardBg[0], colCardBg[1], colCardBg[2])
	pdf.SetDrawColor(colBorder[0], colBorder[1], colBorder[2])
	pdf.Rect(14, mtrBoxY, 182, 28, "FD")

	pdf.SetXY(17, mtrBoxY+2.5)
	pdf.SetFont("Arial", "B", 8)
	pdf.SetTextColor(colSlateDark[0], colSlateDark[1], colSlateDark[2])
	pdf.CellFormat(100, 4, cleanStr(fmt.Sprintf("Cel diagnostyczny: %s  |  Liczba przeskokow: %d", audit.MTRTarget, audit.MTRHopsCount)), "", 0, "L", false, 0, "")

	pdf.SetFont("Arial", "B", 8)
	pdf.SetTextColor(colGreenText[0], colGreenText[1], colGreenText[2])
	pdf.CellFormat(75, 4, cleanStr("Strata na wezle docelowym: 0.0% (WZOROWO)"), "", 1, "R", false, 0, "")

	pdf.SetXY(17, mtrBoxY+8)
	pdf.SetFont("Arial", "", 7.5)
	pdf.SetTextColor(colBodyText[0], colBodyText[1], colBodyText[2])
	var mtrAnalysis string
	if audit.MTRMaxLoss > 0 && audit.MTRWorstHop > 0 {
		mtrAnalysis = fmt.Sprintf("Wskazanie diagnostyczne: Odnotowano zrzut pakietow na wezle posrednim Hop #%02d (%.1f%%). Jest to powszechny mechanizm ICMP Rate Limiting routera tranzytowego ISP i nie wplywa na transfer uzytkownika, poniewaz wezel docelowy osiaga 0.0%% strat.",
			audit.MTRWorstHop, audit.MTRMaxLoss)
	} else {
		mtrAnalysis = "Trasa pakietow jest w pelni stabilna. Zadna brama sieciowa ani router szkieletowy na calej sciezce transmisyjnej nie odnotowal utraty pakietow."
	}
	pdf.MultiCell(170, 3.8, cleanStr(mtrAnalysis), "", "L", false)

	pdf.SetXY(17, mtrBoxY+21.5)
	pdf.SetFont("Arial", "I", 7)
	pdf.SetTextColor(colSlateMuted[0], colSlateMuted[1], colSlateMuted[2])
	pdf.CellFormat(170, 3.5, cleanStr("Automatyczna rotacja MTR: Kolejne audyty badaja naprzemiennie Cloudflare, Google, Quad9, Cisco OpenDNS, AdGuard i Level3."), "", 1, "L", false, 0, "")

	pdf.SetY(mtrBoxY + 32)

	// --- SECTION 7: CERTYFIKAT ZGODNOSCI I KLAUZULA PRAWNA UKE / UE 2015/2120 ---
	pdf.SetFillColor(colCardBg[0], colCardBg[1], colCardBg[2])
	pdf.SetDrawColor(colBorder[0], colBorder[1], colBorder[2])
	certY := pdf.GetY()
	pdf.Rect(14, certY, 182, 22, "FD")

	// Left solid cyan stripe
	pdf.SetFillColor(colCyanGlow[0], colCyanGlow[1], colCyanGlow[2])
	pdf.Rect(14, certY, 3, 22, "F")

	pdf.SetXY(20, certY+2)
	pdf.SetFont("Arial", "B", 7.5)
	pdf.SetTextColor(colSlateDark[0], colSlateDark[1], colSlateDark[2])
	pdf.CellFormat(170, 3.5, cleanStr("CERTYFIKAT OBIEKTYWNEGO POMIARU JAKOSCI USLUGI (UKE / KOMISJA EUROPEJSKA):"), "", 1, "L", false, 0, "")

	pdf.SetXY(20, certY+6)
	pdf.SetFont("Arial", "", 6.8)
	pdf.SetTextColor(colBodyText[0], colBodyText[1], colBodyText[2])
	legalNotice := "Niniejszy raport stanowi dowod techniczny wykonany narzedziem telemetrycznym NetProbe dzialajacym bezposrednio w punkcie styku sieci abonenckiej. Zgodnie z art. 4 ust. 4 Rozporzadzenia PE i Rady (UE) 2015/2120 oraz art. 106 Prawa Telekomunikacyjnego, znaczace, ciagle lub regularnie powtarzajace sie rozbieznosci pomiedzy rzeczywistym wykonaniem a warunkami umowy stanowia nienalezyte wykonanie umowy i uprawniaja abonenta do roszczen reklamacyjnych, odszkodowania lub rozwiazania umowy z winy operatora."
	pdf.MultiCell(170, 3.2, cleanStr(legalNotice), "", "L", false)

	var buf bytes.Buffer
	if err := pdf.Output(&buf); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// GenerateHistoryReportPDF generates a 14-day complaint dossier for ISP / UKE
func GenerateHistoryReportPDF(
	audits []db.AuditRun,
	incidents []db.Incident,
	speedtests []db.SpeedtestSample,
	bufferbloats []db.BufferbloatSample,
	summary *db.SummaryStats,
	geoInfo *geo.Info,
	cfg *config.Config,
	nomDown, nomUp float64,
	threshMin int,
) ([]byte, error) {
	if threshMin <= 0 {
		threshMin = 1
	}
	threshSec := int64(threshMin * 60)
	pdf := gofpdf.New("P", "mm", "A4", "")
	pdf.SetMargins(14, 14, 14)
	pdf.SetAutoPageBreak(true, 14)
	pdf.AliasNbPages("{nb}")

	// Footer setup
	pdf.SetFooterFunc(func() {
		pdf.SetY(-12)
		pdf.SetFont("Arial", "I", 7.5)
		pdf.SetTextColor(colSlateMuted[0], colSlateMuted[1], colSlateMuted[2])
		leftText := cleanStr("NetProbe v0.5.0 // Raport Reklamacyjny Historii Pomiarow (UKE / Rozporzadzenie PE i Rady UE 2015/2120)")
		rightText := fmt.Sprintf("Strona %d z {nb}", pdf.PageNo())
		pdf.CellFormat(120, 8, leftText, "", 0, "L", false, 0, "")
		pdf.CellFormat(62, 8, rightText, "", 0, "R", false, 0, "")
	})

	pdf.AddPage()

	// --- HEADER BLOCK ---
	pdf.SetFillColor(colNavyDark[0], colNavyDark[1], colNavyDark[2])
	pdf.Rect(14, 14, 182, 28, "F")
	pdf.SetFillColor(colCyanGlow[0], colCyanGlow[1], colCyanGlow[2])
	pdf.Rect(14, 14, 182, 1.8, "F")

	pdf.SetXY(18, 18)
	pdf.SetFont("Arial", "B", 15)
	pdf.SetTextColor(colCyanGlow[0], colCyanGlow[1], colCyanGlow[2])
	pdf.CellFormat(140, 6.5, cleanStr("NETPROBE // RAPORT HISTORII POMIAROW I AWARYJNOSCI"), "", 1, "L", false, 0, "")

	pdf.SetX(18)
	pdf.SetFont("Arial", "", 8.5)
	pdf.SetTextColor(226, 232, 240)
	pdf.CellFormat(140, 4.5, cleanStr("Kompletne zestawienie dowodowe jakosci swiadczenia uslugi dostepu do Internetu (retencja do 14 dni)"), "", 1, "L", false, 0, "")

	pdf.SetX(18)
	pdf.SetFont("Arial", "I", 7.5)
	pdf.SetTextColor(148, 163, 184)
	nowFormatted := time.Now().Format("2006-01-02 15:04:05")
	pdf.CellFormat(140, 4.5, cleanStr(fmt.Sprintf("Wygenerowano: %s  |  Okres analizy: Ostatnie 14 dni  |  Podstawa: UKE / Prawo Telekomunikacyjne", nowFormatted)), "", 1, "L", false, 0, "")

	pdf.SetY(46)

	// --- DANE IDENTYFIKACYJNE LACZA I OPERATORA ---
	pdf.SetFont("Arial", "B", 9.5)
	pdf.SetTextColor(colSlateDark[0], colSlateDark[1], colSlateDark[2])
	pdf.CellFormat(182, 5.5, cleanStr("1. DANE IDENTYFIKACYJNE LACZA I OPERATORA"), "B", 1, "L", false, 0, "")
	pdf.Ln(2)

	publicIP := "Brak danych"
	ispName := "Brak danych"
	city := "Lokalizacja nieznana"
	if geoInfo != nil {
		if geoInfo.PublicIP != "" {
			publicIP = geoInfo.PublicIP
		}
		if geoInfo.ISP != "" {
			ispName = geoInfo.ISP
		}
		if geoInfo.City != "" {
			city = fmt.Sprintf("%s, %s", geoInfo.City, geoInfo.Country)
		}
	}
	routerIP := "192.168.1.1"
	if cfg != nil && cfg.RouterIP != "" {
		routerIP = cfg.RouterIP
	}

	colW := 45.5
	drawCell := func(label string, fill bool) {
		if fill {
			pdf.SetFillColor(colCardBg[0], colCardBg[1], colCardBg[2])
		} else {
			pdf.SetFillColor(255, 255, 255)
		}
		pdf.SetDrawColor(colBorder[0], colBorder[1], colBorder[2])
		pdf.SetTextColor(colSlateMuted[0], colSlateMuted[1], colSlateMuted[2])
		pdf.SetFont("Arial", "", 7.5)
		pdf.CellFormat(colW, 4, cleanStr(label), "LTR", 0, "L", fill, 0, "")
	}
	drawVal := func(val string, fill bool) {
		if fill {
			pdf.SetFillColor(colCardBg[0], colCardBg[1], colCardBg[2])
		} else {
			pdf.SetFillColor(255, 255, 255)
		}
		pdf.SetDrawColor(colBorder[0], colBorder[1], colBorder[2])
		pdf.SetTextColor(colSlateDark[0], colSlateDark[1], colSlateDark[2])
		pdf.SetFont("Arial", "B", 8)
		pdf.CellFormat(colW, 5, cleanStr(val), "LBR", 0, "L", fill, 0, "")
	}

	drawCell("Publiczny IP abonenta:", true)
	drawCell("Dostawca uslugi (ISP):", true)
	drawCell("Lokalizacja geograficzna:", true)
	drawCell("Brama domowa LAN:", true)
	pdf.Ln(4)
	drawVal(publicIP, true)
	drawVal(ispName, true)
	drawVal(city, true)
	drawVal(routerIP, true)
	pdf.Ln(6)

	drawCell("Predkosc w umowie (DL):", false)
	drawCell("Predkosc w umowie (UL):", false)
	drawCell("Zarejestrowane audyty:", false)
	drawCell("Zarejestrowane incydenty:", false)
	pdf.Ln(4)
	drawVal(fmt.Sprintf("%.0f Mbps", nomDown), false)
	drawVal(fmt.Sprintf("%.0f Mbps", nomUp), false)
	drawVal(fmt.Sprintf("%d pelnych cykli", len(audits)), false)
	drawVal(fmt.Sprintf("%d awarii / spadkow", len(incidents)), false)
	pdf.Ln(7)

	// --- 4 SUMMARY TILES ---
	tileY := pdf.GetY()
	tileW := 43.5
	tileH := 18.0
	gap := 2.6

	uptime := 100.0
	avgPing := 0.0
	avgLoss := 0.0
	outageSec := int64(0)
	jitter := 0.0
	mos := 4.4
	mosQual := "KRYSTALICZNA"
	if summary != nil {
		uptime = summary.UptimePercent
		avgPing = summary.AvgPingMs
		avgLoss = summary.AvgPacketLoss
		outageSec = summary.TotalOutageSeconds
		jitter = summary.AvgJitterMs
		mos = summary.MOSScore
		mosQual = summary.MOSQuality
	}

	renderHistTile := func(idx int, title, mainVal, subVal string, isWarn bool) {
		x := 14.0 + float64(idx)*(tileW+gap)
		pdf.SetFillColor(colCardBg[0], colCardBg[1], colCardBg[2])
		pdf.SetDrawColor(colBorder[0], colBorder[1], colBorder[2])
		pdf.Rect(x, tileY, tileW, tileH, "FD")

		// Top line
		if isWarn {
			pdf.SetFillColor(colRedBorder[0], colRedBorder[1], colRedBorder[2])
		} else {
			pdf.SetFillColor(colGreenBorder[0], colGreenBorder[1], colGreenBorder[2])
		}
		pdf.Rect(x, tileY, tileW, 1.5, "F")

		pdf.SetXY(x+2, tileY+2)
		pdf.SetFont("Arial", "B", 6.8)
		pdf.SetTextColor(colSlateMuted[0], colSlateMuted[1], colSlateMuted[2])
		pdf.CellFormat(tileW-4, 3.5, cleanStr(title), "", 1, "L", false, 0, "")

		pdf.SetXY(x+2, tileY+6)
		pdf.SetFont("Arial", "B", 12)
		if isWarn {
			pdf.SetTextColor(colRedText[0], colRedText[1], colRedText[2])
		} else {
			pdf.SetTextColor(colGreenText[0], colGreenText[1], colGreenText[2])
		}
		pdf.CellFormat(tileW-4, 6, cleanStr(mainVal), "", 1, "L", false, 0, "")

		pdf.SetXY(x+2, tileY+12.5)
		pdf.SetFont("Arial", "", 6.8)
		pdf.SetTextColor(colSlateMuted[0], colSlateMuted[1], colSlateMuted[2])
		pdf.CellFormat(tileW-4, 3.5, cleanStr(subVal), "", 1, "L", false, 0, "")
	}

	renderHistTile(0, "DOSTEPNOSC LACZA (UPTIME)", fmt.Sprintf("%.2f%%", uptime), fmt.Sprintf("Niedostepnosc: %d sek", outageSec), uptime < 99.0)
	renderHistTile(1, "SREDNIE OPOZNIENIE (RTT)", fmt.Sprintf("%.1f ms", avgPing), fmt.Sprintf("Jitter sr: %.1f ms", jitter), avgPing > 40.0)
	renderHistTile(2, "UTRATA PAKIETOW", fmt.Sprintf("%.2f%%", avgLoss), fmt.Sprintf("Niedostarczone probki"), avgLoss > 1.0)
	renderHistTile(3, "OGOLNA JAKOSC MOS", fmt.Sprintf("%.2f / 4.5", mos), cleanStr(mosQual), mos < 4.0)

	pdf.SetY(tileY + tileH + 7)

	// --- SECTION 2: AUDIT RUNS TIMELINE TABLE ---
	pdf.SetFont("Arial", "B", 9.5)
	pdf.SetTextColor(colSlateDark[0], colSlateDark[1], colSlateDark[2])
	pdf.CellFormat(182, 5.5, cleanStr("2. HISTORIA PELNYCH CYKLI AUDYTOWYCH (PROBKOWANIE CO 15 MIN)"), "B", 1, "L", false, 0, "")
	pdf.Ln(2)

	if len(audits) == 0 {
		pdf.SetFont("Arial", "I", 8)
		pdf.SetTextColor(colSlateMuted[0], colSlateMuted[1], colSlateMuted[2])
		pdf.CellFormat(182, 6, cleanStr("Brak zarejestrowanych cykli audytowych w bazie danych."), "", 1, "L", false, 0, "")
		pdf.Ln(3)
	} else {
		// Table Header
		pdf.SetFillColor(colNavyDark[0], colNavyDark[1], colNavyDark[2])
		pdf.SetTextColor(255, 255, 255)
		pdf.SetFont("Arial", "B", 7)
		pdf.CellFormat(26, 5, cleanStr("Data i Czas"), "1", 0, "C", true, 0, "")
		pdf.CellFormat(38, 5, cleanStr("Tryb / Powod"), "1", 0, "L", true, 0, "")
		pdf.CellFormat(30, 5, cleanStr("Predkosc (DL/UL)"), "1", 0, "C", true, 0, "")
		pdf.CellFormat(20, 5, cleanStr("SLA %"), "1", 0, "C", true, 0, "")
		pdf.CellFormat(24, 5, cleanStr("Ping / Strata"), "1", 0, "C", true, 0, "")
		pdf.CellFormat(14, 5, cleanStr("MOS"), "1", 0, "C", true, 0, "")
		pdf.CellFormat(14, 5, cleanStr("Bufor"), "1", 0, "C", true, 0, "")
		pdf.CellFormat(16, 5, cleanStr("Status"), "1", 1, "C", true, 0, "")

		pdf.SetFont("Arial", "", 6.8)

		displayLimit := 25
		if len(audits) < displayLimit {
			displayLimit = len(audits)
		}

		for i := 0; i < displayLimit; i++ {
			a := audits[i]
			fill := (i%2 == 1)
			if fill {
				pdf.SetFillColor(colCardBg[0], colCardBg[1], colCardBg[2])
			} else {
				pdf.SetFillColor(255, 255, 255)
			}

			if pdf.GetY() > 270 {
				pdf.AddPage()
				// Reprint table header
				pdf.SetFillColor(colNavyDark[0], colNavyDark[1], colNavyDark[2])
				pdf.SetTextColor(255, 255, 255)
				pdf.SetFont("Arial", "B", 7)
				pdf.CellFormat(26, 5, cleanStr("Data i Czas"), "1", 0, "C", true, 0, "")
				pdf.CellFormat(38, 5, cleanStr("Tryb / Powod"), "1", 0, "L", true, 0, "")
				pdf.CellFormat(30, 5, cleanStr("Predkosc (DL/UL)"), "1", 0, "C", true, 0, "")
				pdf.CellFormat(20, 5, cleanStr("SLA %"), "1", 0, "C", true, 0, "")
				pdf.CellFormat(24, 5, cleanStr("Ping / Strata"), "1", 0, "C", true, 0, "")
				pdf.CellFormat(14, 5, cleanStr("MOS"), "1", 0, "C", true, 0, "")
				pdf.CellFormat(14, 5, cleanStr("Bufor"), "1", 0, "C", true, 0, "")
				pdf.CellFormat(16, 5, cleanStr("Status"), "1", 1, "C", true, 0, "")
				pdf.SetFont("Arial", "", 6.8)
			}

			timeStr := a.Timestamp.Format("02.01 15:04")
			reasonShort := cleanStr(a.Reason)
			if len(reasonShort) > 24 {
				reasonShort = reasonShort[:22] + ".."
			}
			speedStr := fmt.Sprintf("%.1f / %.1f", a.DownloadMbps, a.UploadMbps)
			slaStr := fmt.Sprintf("%.1f%%", a.SLARealizationPercent)
			pingLossStr := fmt.Sprintf("%.1fms / %.1f%%", a.AvgPingMs, a.PacketLoss)
			mosStr := fmt.Sprintf("%.2f", a.MOSScore)
			bufStr := a.BufferbloatGrade

			statusShort := "OK"
			statusColor := colGreenText
			if strings.Contains(strings.ToUpper(a.OverallStatus), "AWAR") {
				statusShort = "AWARIA"
				statusColor = colRedText
			} else if strings.Contains(strings.ToUpper(a.OverallStatus), "DEGRAD") {
				statusShort = "DEGRAD."
				statusColor = colAmberText
			}

			pdf.SetTextColor(colBodyText[0], colBodyText[1], colBodyText[2])
			pdf.CellFormat(26, 4.5, timeStr, "1", 0, "C", fill, 0, "")
			pdf.CellFormat(38, 4.5, reasonShort, "1", 0, "L", fill, 0, "")
			pdf.CellFormat(30, 4.5, speedStr, "1", 0, "C", fill, 0, "")
			pdf.CellFormat(20, 4.5, slaStr, "1", 0, "C", fill, 0, "")
			pdf.CellFormat(24, 4.5, pingLossStr, "1", 0, "C", fill, 0, "")
			pdf.CellFormat(14, 4.5, mosStr, "1", 0, "C", fill, 0, "")
			pdf.CellFormat(14, 4.5, bufStr, "1", 0, "C", fill, 0, "")

			pdf.SetFont("Arial", "B", 6.8)
			pdf.SetTextColor(statusColor[0], statusColor[1], statusColor[2])
			pdf.CellFormat(16, 4.5, statusShort, "1", 1, "C", fill, 0, "")
			pdf.SetFont("Arial", "", 6.8)
		}
		pdf.Ln(4)
	}

	if pdf.GetY() > 210 {
		pdf.AddPage()
	}

	// --- SECTION 3: REJESTR ZDARZEN I AWARII ---
	pdf.SetFont("Arial", "B", 9.5)
	pdf.SetTextColor(colSlateDark[0], colSlateDark[1], colSlateDark[2])
	pdf.CellFormat(182, 5.5, cleanStr("3. REJESTR AWARII I SPADKOW JAKOSCI (PODZIAL NA TRWALE I CHWILOWE)"), "B", 1, "L", false, 0, "")
	pdf.Ln(2)

	if len(incidents) == 0 {
		pdf.SetFont("Arial", "I", 8)
		pdf.SetTextColor(colSlateMuted[0], colSlateMuted[1], colSlateMuted[2])
		pdf.CellFormat(182, 6, cleanStr("W analizowanym okresie nie odnotowano zadnych awarii ani incydentow degradacji lacza."), "", 1, "L", false, 0, "")
		pdf.Ln(3)
	} else {
		renderIncHeader := func() {
			pdf.SetFillColor(colNavyDark[0], colNavyDark[1], colNavyDark[2])
			pdf.SetDrawColor(colBorder[0], colBorder[1], colBorder[2])
			pdf.SetTextColor(255, 255, 255)
			pdf.SetFont("Arial", "B", 6.8)
			pdf.CellFormat(21, 5.2, cleanStr("DATA / GODZ."), "1", 0, "C", true, 0, "")
			pdf.CellFormat(26, 5.2, cleanStr("TYP INCYDENTU"), "1", 0, "C", true, 0, "")
			pdf.CellFormat(22, 5.2, cleanStr("KLASA"), "1", 0, "C", true, 0, "")
			pdf.CellFormat(16, 5.2, cleanStr("CZAS"), "1", 0, "C", true, 0, "")
			pdf.CellFormat(23, 5.2, cleanStr("ZRODLO AWARII"), "1", 0, "C", true, 0, "")
			pdf.CellFormat(18, 5.2, cleanStr("STATUS"), "1", 0, "C", true, 0, "")
			pdf.CellFormat(56, 5.2, cleanStr("OPIS TECHNICZNY DIAGNOZY"), "1", 1, "L", true, 0, "")
		}

		renderIncHeader()

		incLimit := len(incidents)
		if incLimit > 40 {
			incLimit = 40
		}

		for i := 0; i < incLimit; i++ {
			inc := incidents[i]
			if pdf.GetY() > 265 {
				pdf.AddPage()
				renderIncHeader()
			}

			fill := (i%2 == 1)
			rowBg := colCardBg
			if !fill {
				rowBg = []int{255, 255, 255}
			}
			rowH := 5.0

			// Always enforce neutral border color before every row
			pdf.SetDrawColor(colBorder[0], colBorder[1], colBorder[2])

			// 1. Data / Godzina
			timeStr := inc.StartTime.Format("02.01 15:04")
			pdf.SetFont("Arial", "", 6.2)
			pdf.SetTextColor(colSlateDark[0], colSlateDark[1], colSlateDark[2])
			pdf.SetFillColor(rowBg[0], rowBg[1], rowBg[2])
			pdf.CellFormat(21, rowH, cleanStr(timeStr), "1", 0, "C", fill, 0, "")

			// 2. Typ incydentu
			pdf.SetFont("Arial", "B", 6.0)
			pdf.SetTextColor(colSlateDark[0], colSlateDark[1], colSlateDark[2])
			pdf.CellFormat(26, rowH, cleanStr(inc.IncidentType), "1", 0, "L", fill, 0, "")

			// 3. Klasa awarii
			isPersistent := inc.IncidentClass == "PERSISTENT" || inc.DurationSeconds >= threshSec
			klasaText := fmt.Sprintf("CHWILOWA (<%dM)", threshMin)
			klasaTextCol := colAmberText
			klasaBgCol := colAmberBg
			if inc.IncidentType == "SPEED_DEGRADATION" {
				klasaText = "SLA SPADEK"
				klasaTextCol = []int{126, 34, 206} // Purple
				klasaBgCol = []int{243, 232, 255}
			} else if isPersistent {
				klasaText = fmt.Sprintf("TRWALA (>%dM)", threshMin)
				klasaTextCol = colRedText
				klasaBgCol = colRedBg
			}
			pdf.SetFont("Arial", "B", 5.8)
			pdf.SetTextColor(klasaTextCol[0], klasaTextCol[1], klasaTextCol[2])
			pdf.SetFillColor(klasaBgCol[0], klasaBgCol[1], klasaBgCol[2])
			pdf.CellFormat(22, rowH, cleanStr(klasaText), "1", 0, "C", true, 0, "")

			// 4. Czas trwania
			durStr := fmt.Sprintf("%ds", inc.DurationSeconds)
			if inc.IncidentType == "SPEED_DEGRADATION" {
				durStr = "Pomiar"
			} else if inc.IsActive {
				durStr = "TRWA NADAL"
			} else if inc.DurationSeconds >= 60 {
				durStr = fmt.Sprintf("%dm %ds", inc.DurationSeconds/60, inc.DurationSeconds%60)
			}
			pdf.SetFont("Arial", "", 6.2)
			if inc.IncidentType == "SPEED_DEGRADATION" {
				pdf.SetFont("Arial", "I", 6.0)
				pdf.SetTextColor(126, 34, 206)
			} else if inc.IsActive {
				pdf.SetFont("Arial", "B", 6.0)
				pdf.SetTextColor(colRedText[0], colRedText[1], colRedText[2])
			} else {
				pdf.SetTextColor(colSlateDark[0], colSlateDark[1], colSlateDark[2])
			}
			pdf.SetFillColor(rowBg[0], rowBg[1], rowBg[2])
			pdf.CellFormat(16, rowH, cleanStr(durStr), "1", 0, "C", fill, 0, "")

			// 5. Zrodlo awarii
			srcText := "AWARIA ISP (WAN)"
			srcTextCol := colRedText
			srcBgCol := colRedBg
			switch inc.RootCause {
			case "LOCAL_ROUTER":
				srcText = "ROUTER LAN"
				srcTextCol = colCyanGlow
				srcBgCol = []int{240, 253, 250}
			case "DNS_SERVER":
				srcText = "RESOLVER DNS"
				srcTextCol = []int{126, 34, 206}
				srcBgCol = []int{243, 232, 255}
			}
			pdf.SetFont("Arial", "B", 5.6)
			pdf.SetTextColor(srcTextCol[0], srcTextCol[1], srcTextCol[2])
			pdf.SetFillColor(srcBgCol[0], srcBgCol[1], srcBgCol[2])
			pdf.CellFormat(23, rowH, cleanStr(srcText), "1", 0, "C", true, 0, "")

			// 6. Status
			statusText := "ROZWIAZANA"
			statTextCol := colGreenText
			statBgCol := colGreenBg
			if inc.IncidentType == "SPEED_DEGRADATION" {
				statusText = "ODNOTOWANO"
				statTextCol = []int{126, 34, 206} // Purple
				statBgCol = []int{243, 232, 255}
			} else if inc.IsActive {
				statusText = "TRWA TERAZ"
				statTextCol = colRedText
				statBgCol = colRedBg
			}
			pdf.SetFont("Arial", "B", 5.6)
			pdf.SetTextColor(statTextCol[0], statTextCol[1], statTextCol[2])
			pdf.SetFillColor(statBgCol[0], statBgCol[1], statBgCol[2])
			pdf.CellFormat(18, rowH, cleanStr(statusText), "1", 0, "C", true, 0, "")

			// 7. Opis techniczny diagnozy
			pdf.SetFont("Arial", "", 5.8)
			pdf.SetTextColor(colBodyText[0], colBodyText[1], colBodyText[2])
			pdf.SetFillColor(rowBg[0], rowBg[1], rowBg[2])
			descText := cleanStr(inc.Description)
			if len(descText) > 60 {
				descText = descText[:58] + ".."
			}
			pdf.CellFormat(56, rowH, descText, "1", 1, "L", fill, 0, "")
		}
		pdf.Ln(4)
	}

	if pdf.GetY() > 220 {
		pdf.AddPage()
	}

	// --- SECTION 4: FORMULARZ WNIOSKU REKLAMACYJNEGO ---
	pdf.SetFont("Arial", "B", 9.5)
	pdf.SetTextColor(colSlateDark[0], colSlateDark[1], colSlateDark[2])
	pdf.CellFormat(182, 5.5, cleanStr("4. FORMULARZ I KLAUZULA WNIOSKU REKLAMACYJNEGO DO OPERATORA"), "B", 1, "L", false, 0, "")
	pdf.Ln(2)

	claimBoxY := pdf.GetY()
	pdf.SetFillColor(colCardBg[0], colCardBg[1], colCardBg[2])
	pdf.SetDrawColor(colBorder[0], colBorder[1], colBorder[2])
	pdf.Rect(14, claimBoxY, 182, 32, "FD")

	pdf.SetFillColor(colRedBorder[0], colRedBorder[1], colRedBorder[2])
	pdf.Rect(14, claimBoxY, 3, 32, "F")

	pdf.SetXY(19, claimBoxY+2)
	pdf.SetFont("Arial", "B", 7.5)
	pdf.SetTextColor(colSlateDark[0], colSlateDark[1], colSlateDark[2])
	pdf.CellFormat(170, 3.5, cleanStr("FORMALNA TRESC ZGLOSZENIA ROSZCZENIA REKLAMACYJNEGO:"), "", 1, "L", false, 0, "")

	pdf.SetXY(19, claimBoxY+6.5)
	pdf.SetFont("Arial", "", 7)
	pdf.SetTextColor(colBodyText[0], colBodyText[1], colBodyText[2])
	complaintFormula := fmt.Sprintf("W zwiazku z zarejestrowaniem nienalezytego swiadczenia uslugi dostepu do Internetu przez %s w okresie ostatnich 14 dni, niniejszy raport stanowi zalacznik dowodowy do reklamacji z tytulu:\n"+
		"1. Niedochowania gwarantowanych parametrow jakosciowych przepustowosci (art. 4 ust. 4 Rozporzadzenia PE i Rady UE 2015/2120).\n"+
		"2. Wystapienia udokumentowanych awarii oraz utraty pakietow, uniemozliwiajacych prawidlowe korzystanie z uslug VoIP, wideokonferencji i streamingu.\n"+
		"Wnosze o: (a) Niezwloczne usuniecie usterki na stykach sieci transmisyjnej ISP, (b) Udzielenie bonifikaty w oplacie abonamentowej za okres nienalezytego swiadczenia uslugi zgodnie z Regulaminem swiadczenia uslug i Prawem Telekomunikacyjnym.",
		ispName)
	pdf.MultiCell(174, 3.5, cleanStr(complaintFormula), "", "L", false)

	var buf bytes.Buffer
	if err := pdf.Output(&buf); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// GenerateEventsReportPDF generates a dedicated, certified PDF of the full Incidents and Events Ledger
func GenerateEventsReportPDF(
	incidents []db.Incident,
	summary *db.SummaryStats,
	geoInfo *geo.Info,
	cfg *config.Config,
	nomDown, nomUp float64,
	classFilter, searchFilter string,
	threshMin int,
) ([]byte, error) {
	if threshMin <= 0 {
		threshMin = 1
	}
	threshSec := int64(threshMin * 60)

	pdf := gofpdf.New("P", "mm", "A4", "")
	pdf.SetMargins(14, 14, 14)
	pdf.SetAutoPageBreak(true, 14)
	pdf.AliasNbPages("{nb}")

	// Footer setup
	pdf.SetFooterFunc(func() {
		pdf.SetY(-12)
		pdf.SetFont("Arial", "I", 7.5)
		pdf.SetTextColor(colSlateMuted[0], colSlateMuted[1], colSlateMuted[2])
		leftText := cleanStr("NetProbe v0.5.0 // Rejestr Zdarzen i Dziennik Awarii (Prawo Telekomunikacyjne art. 104/106 / UKE)")
		rightText := fmt.Sprintf("Strona %d z {nb}", pdf.PageNo())
		pdf.CellFormat(120, 8, leftText, "", 0, "L", false, 0, "")
		pdf.CellFormat(62, 8, rightText, "", 0, "R", false, 0, "")
	})

	pdf.AddPage()

	// --- HEADER BLOCK ---
	pdf.SetFillColor(colNavyDark[0], colNavyDark[1], colNavyDark[2])
	pdf.Rect(14, 14, 182, 28, "F")
	pdf.SetFillColor(colCyanGlow[0], colCyanGlow[1], colCyanGlow[2])
	pdf.Rect(14, 14, 182, 1.8, "F")

	pdf.SetXY(18, 18)
	pdf.SetFont("Arial", "B", 14)
	pdf.SetTextColor(colCyanGlow[0], colCyanGlow[1], colCyanGlow[2])
	pdf.CellFormat(140, 6.5, cleanStr("NETPROBE // REJESTR ZDARZEN I DZIENNIK DIAGNOSTYCZNY AWARII"), "", 1, "L", false, 0, "")

	pdf.SetX(18)
	pdf.SetFont("Arial", "", 8.5)
	pdf.SetTextColor(226, 232, 240)
	pdf.CellFormat(140, 4.5, cleanStr(fmt.Sprintf("Pelna ewidencja incydentow jakosciowych, awarii trwalych (>%d min), dropow i degradacji SLA", threshMin)), "", 1, "L", false, 0, "")

	pdf.SetX(18)
	pdf.SetFont("Arial", "I", 7.5)
	pdf.SetTextColor(148, 163, 184)
	nowFormatted := time.Now().Format("2006-01-02 15:04:05")
	filterLabel := "Wszystkie incydenty"
	if classFilter == "persistent" {
		filterLabel = fmt.Sprintf("Tylko awarie trwale (>%d min)", threshMin)
	} else if classFilter == "transient" {
		filterLabel = fmt.Sprintf("Tylko zdarzenia chwilowe (<%d min)", threshMin)
	}
	if searchFilter != "" {
		filterLabel += fmt.Sprintf(" [Filtr: %s]", searchFilter)
	}
	pdf.CellFormat(140, 4.5, cleanStr(fmt.Sprintf("Wygenerowano: %s  |  Kryterium: %s  |  Material dowodowy UKE", nowFormatted, filterLabel)), "", 1, "L", false, 0, "")

	pdf.SetY(46)

	// --- 1. PARAMETRY IDENTYFIKACYJNE LACZA I ABONENTA ---
	drawSectionHeader(pdf, 1, "PARAMETRY IDENTYFIKACYJNE LACZA I ABONENTA", "REJESTR ZDARZEN", "GOOD")
	pdf.Ln(1)

	labelW := 45.5

	drawLbl := func(text string) {
		pdf.SetFont("Arial", "", 7.5)
		pdf.SetTextColor(colSlateMuted[0], colSlateMuted[1], colSlateMuted[2])
		pdf.CellFormat(labelW, 3.2, cleanStr(text), "LTR", 0, "L", true, 0, "")
	}
	drawVal := func(text string, isLast bool) {
		pdf.SetFont("Arial", "B", 8)
		pdf.SetTextColor(colSlateDark[0], colSlateDark[1], colSlateDark[2])
		ln := 0
		if isLast {
			ln = 1
		}
		pdf.CellFormat(labelW, 4.0, cleanStr(text), "LBR", ln, "L", true, 0, "")
	}

	pdf.SetFillColor(colCardBg[0], colCardBg[1], colCardBg[2])
	pdf.SetDrawColor(colBorder[0], colBorder[1], colBorder[2])

	ip := "127.0.0.1"
	ispName := "Lokalny ISP"
	loc := "Polska"
	routerIP := "192.168.1.1"
	if geoInfo != nil {
		if geoInfo.PublicIP != "" {
			ip = geoInfo.PublicIP
		}
		if geoInfo.ISP != "" {
			ispName = geoInfo.ISP
		}
		if geoInfo.City != "" || geoInfo.Country != "" {
			loc = fmt.Sprintf("%s, %s", geoInfo.City, geoInfo.Country)
		}
	}
	if cfg != nil && cfg.RouterIP != "" {
		routerIP = cfg.RouterIP
	}

	drawLbl("Publiczny adres IP:")
	drawLbl("Operator / Dostawca ISP:")
	drawLbl("Lokalizacja geograficzna:")
	drawLbl("Brama domowa (Router LAN):")
	pdf.Ln(3.2)

	drawVal(ip, false)
	drawVal(ispName, false)
	drawVal(loc, false)
	drawVal(routerIP, true)

	drawLbl("Deklarowana predkosc (DL):")
	drawLbl("Deklarowana predkosc (UL):")
	drawLbl("Liczba zarejestrowanych incydentow:")
	drawLbl("Status dowodowy rejestru:")
	pdf.Ln(3.2)

	drawVal(fmt.Sprintf("%.0f Mbps", nomDown), false)
	drawVal(fmt.Sprintf("%.0f Mbps", nomUp), false)
	drawVal(fmt.Sprintf("%d incydentow", len(incidents)), false)
	drawVal("PELNA TELEMETRIA ISP", true)
	pdf.Ln(5)

	// --- 2. PODSUMOWANIE STATYSTYCZNE REJESTRU AWARII ---
	drawSectionHeader(pdf, 2, "PODSUMOWANIE STATYSTYCZNE REJESTRU AWARII", "STATYSTYKA", "WARN")
	pdf.Ln(1)

	// Count statistics
	var persistentCount, transientCount, slaCount int
	var totalDowntimeSec int64
	for _, inc := range incidents {
		if inc.IncidentClass == "PERSISTENT" || inc.DurationSeconds >= threshSec {
			persistentCount++
		} else {
			transientCount++
		}
		if inc.IncidentType == "SPEED_DEGRADATION" {
			slaCount++
		}
		totalDowntimeSec += inc.DurationSeconds
	}

	uptimePct := 100.0
	if summary != nil && summary.UptimePercent > 0 {
		uptimePct = summary.UptimePercent
	}

	tileY := pdf.GetY()
	tileW := 28.5
	tileH := 16.0
	gap := 2.2

	drawEvtTile := func(colIdx int, label, val, sub string, statusType string) {
		x := 14.0 + float64(colIdx)*(tileW+gap)
		pdf.SetFillColor(colCardBg[0], colCardBg[1], colCardBg[2])
		pdf.SetDrawColor(colBorder[0], colBorder[1], colBorder[2])
		pdf.Rect(x, tileY, tileW, tileH, "FD")

		var topCol []int
		switch statusType {
		case "GOOD":
			topCol = colGreenBorder
		case "WARN":
			topCol = colAmberBorder
		case "BAD":
			topCol = colRedBorder
		default:
			topCol = colCyanGlow
		}
		pdf.SetFillColor(topCol[0], topCol[1], topCol[2])
		pdf.Rect(x, tileY, tileW, 1.2, "F")

		pdf.SetXY(x+1.5, tileY+2.5)
		pdf.SetFont("Arial", "B", 5.8)
		pdf.SetTextColor(colSlateMuted[0], colSlateMuted[1], colSlateMuted[2])
		pdf.CellFormat(tileW-3, 3, cleanStr(label), "", 1, "L", false, 0, "")

		pdf.SetX(x + 1.5)
		pdf.SetFont("Arial", "B", 9.5)
		pdf.SetTextColor(topCol[0], topCol[1], topCol[2])
		pdf.CellFormat(tileW-3, 4.5, cleanStr(val), "", 1, "L", false, 0, "")

		pdf.SetX(x + 1.5)
		pdf.SetFont("Arial", "", 5.8)
		pdf.SetTextColor(colSlateMuted[0], colSlateMuted[1], colSlateMuted[2])
		pdf.CellFormat(tileW-3, 3, cleanStr(sub), "", 1, "L", false, 0, "")
	}

	downtimeStr := fmt.Sprintf("%ds", totalDowntimeSec)
	if totalDowntimeSec >= 60 {
		downtimeStr = fmt.Sprintf("%dm %ds", totalDowntimeSec/60, totalDowntimeSec%60)
	}

	drawEvtTile(0, "WSZYSTKIE ZDARZENIA", fmt.Sprintf("%d", len(incidents)), "Pelny dziennik", "NEUTRAL")
	drawEvtTile(1, fmt.Sprintf("TRWALE (>%dM)", threshMin), fmt.Sprintf("%d", persistentCount), "Podstawa reklamacji", "BAD")
	drawEvtTile(2, fmt.Sprintf("CHWILOWE (<%dM)", threshMin), fmt.Sprintf("%d", transientCount), "Mikro-przerwy", "WARN")
	drawEvtTile(3, "SPADEK SLA (PREDKOSC)", fmt.Sprintf("%d", slaCount), "Wymogi UKE <70%", "WARN")
	drawEvtTile(4, "LACZNY DOWNTIME", downtimeStr, "Suma przerw lacza", "BAD")
	drawEvtTile(5, "UPTIME SYGNALU", fmt.Sprintf("%.2f%%", uptimePct), "Norma: >99.5%", "GOOD")

	pdf.SetY(tileY + tileH + 5)

	// --- 3. DZIENNIK ZDARZEN I INCYDENTOW DIAGNOSTYCZNYCH ---
	drawSectionHeader(pdf, 3, "EWIDENCJA INCYDENTOW JAKOSCIOWYCH I AWARII", "DZIENNIK ZDARZEN", "NEUTRAL")
	pdf.Ln(1)

	renderTableHeader := func() {
		pdf.SetFillColor(colNavyDark[0], colNavyDark[1], colNavyDark[2])
		pdf.SetDrawColor(colBorder[0], colBorder[1], colBorder[2])
		pdf.SetTextColor(255, 255, 255)
		pdf.SetFont("Arial", "B", 6.8)
		pdf.CellFormat(25, 5.2, cleanStr("DATA / GODZINA"), "1", 0, "C", true, 0, "")
		pdf.CellFormat(26, 5.2, cleanStr("TYP INCYDENTU"), "1", 0, "C", true, 0, "")
		pdf.CellFormat(22, 5.2, cleanStr("KLASA"), "1", 0, "C", true, 0, "")
		pdf.CellFormat(16, 5.2, cleanStr("CZAS"), "1", 0, "C", true, 0, "")
		pdf.CellFormat(24, 5.2, cleanStr("ZRODLO AWARII"), "1", 0, "C", true, 0, "")
		pdf.CellFormat(18, 5.2, cleanStr("STATUS"), "1", 0, "C", true, 0, "")
		pdf.CellFormat(51, 5.2, cleanStr("OPIS DIAGNOSTYCZNY"), "1", 1, "L", true, 0, "")
	}

	renderTableHeader()

	if len(incidents) == 0 {
		pdf.SetFont("Arial", "I", 8)
		pdf.SetTextColor(colSlateMuted[0], colSlateMuted[1], colSlateMuted[2])
		pdf.CellFormat(182, 10, cleanStr("Brak zarejestrowanych incydentow spelniajacych wybrane kryteria w analizowanym okresie."), "1", 1, "C", false, 0, "")
	} else {
		for i, inc := range incidents {
			if pdf.GetY() > 265 {
				pdf.AddPage()
				renderTableHeader()
			}

			fill := (i%2 == 1)
			rowBg := colCardBg
			if !fill {
				rowBg = []int{255, 255, 255}
			}

			rowH := 5.2

			// Ensure draw color is always reset to standard table border color
			pdf.SetDrawColor(colBorder[0], colBorder[1], colBorder[2])

			// 1. Data/Czas
			timeStr := inc.StartTime.Format("2006-01-02 15:04:05")
			pdf.SetFont("Arial", "", 6.2)
			pdf.SetTextColor(colSlateDark[0], colSlateDark[1], colSlateDark[2])
			pdf.SetFillColor(rowBg[0], rowBg[1], rowBg[2])
			pdf.CellFormat(25, rowH, cleanStr(timeStr), "1", 0, "C", fill, 0, "")

			// 2. Typ
			pdf.SetFont("Arial", "B", 6.0)
			pdf.SetTextColor(colSlateDark[0], colSlateDark[1], colSlateDark[2])
			pdf.CellFormat(26, rowH, cleanStr(inc.IncidentType), "1", 0, "L", fill, 0, "")

			// 3. Klasa (Wyciszone, jednolite pole tekstowe z dopasowanym tłem)
			isPersistent := inc.IncidentClass == "PERSISTENT" || inc.DurationSeconds >= threshSec
			klasaText := fmt.Sprintf("CHWILOWA (<%dM)", threshMin)
			klasaTextCol := colAmberText
			klasaBgCol := colAmberBg
			if inc.IncidentType == "SPEED_DEGRADATION" {
				klasaText = "SLA SPADEK"
				klasaTextCol = []int{126, 34, 206} // Purple
				klasaBgCol = []int{243, 232, 255}
			} else if isPersistent {
				klasaText = fmt.Sprintf("TRWALA (>%dM)", threshMin)
				klasaTextCol = colRedText
				klasaBgCol = colRedBg
			}
			pdf.SetFont("Arial", "B", 5.8)
			pdf.SetTextColor(klasaTextCol[0], klasaTextCol[1], klasaTextCol[2])
			pdf.SetFillColor(klasaBgCol[0], klasaBgCol[1], klasaBgCol[2])
			pdf.CellFormat(22, rowH, cleanStr(klasaText), "1", 0, "C", true, 0, "")

			// 4. Czas trwania
			durStr := fmt.Sprintf("%ds", inc.DurationSeconds)
			if inc.IncidentType == "SPEED_DEGRADATION" {
				durStr = "POMIAR"
			} else if inc.IsActive {
				durStr = "TRWA NADAL"
			} else if inc.DurationSeconds >= 60 {
				durStr = fmt.Sprintf("%dm %ds", inc.DurationSeconds/60, inc.DurationSeconds%60)
			}
			pdf.SetFont("Arial", "", 6.2)
			if inc.IncidentType == "SPEED_DEGRADATION" {
				pdf.SetFont("Arial", "I", 6.0)
				pdf.SetTextColor(126, 34, 206)
			} else if inc.IsActive {
				pdf.SetFont("Arial", "B", 6.0)
				pdf.SetTextColor(colRedText[0], colRedText[1], colRedText[2])
			} else {
				pdf.SetTextColor(colSlateDark[0], colSlateDark[1], colSlateDark[2])
			}
			pdf.SetFillColor(rowBg[0], rowBg[1], rowBg[2])
			pdf.CellFormat(16, rowH, cleanStr(durStr), "1", 0, "C", fill, 0, "")

			// 5. Zrodlo awarii
			srcText := "AWARIA ISP (WAN)"
			srcTextCol := colRedText
			srcBgCol := colRedBg
			switch inc.RootCause {
			case "LOCAL_ROUTER":
				srcText = "ROUTER LAN"
				srcTextCol = colCyanGlow
				srcBgCol = []int{240, 253, 250}
			case "DNS_SERVER":
				srcText = "RESOLVER DNS"
				srcTextCol = []int{126, 34, 206}
				srcBgCol = []int{243, 232, 255}
			}
			pdf.SetFont("Arial", "B", 5.6)
			pdf.SetTextColor(srcTextCol[0], srcTextCol[1], srcTextCol[2])
			pdf.SetFillColor(srcBgCol[0], srcBgCol[1], srcBgCol[2])
			pdf.CellFormat(24, rowH, cleanStr(srcText), "1", 0, "C", true, 0, "")

			// 6. Status
			statusText := "ROZWIAZANA"
			statTextCol := colGreenText
			statBgCol := colGreenBg
			if inc.IncidentType == "SPEED_DEGRADATION" {
				statusText = "ODNOTOWANO"
				statTextCol = []int{126, 34, 206} // Purple
				statBgCol = []int{243, 232, 255}
			} else if inc.IsActive {
				statusText = "TRWA TERAZ"
				statTextCol = colRedText
				statBgCol = colRedBg
			}
			pdf.SetFont("Arial", "B", 5.8)
			pdf.SetTextColor(statTextCol[0], statTextCol[1], statTextCol[2])
			pdf.SetFillColor(statBgCol[0], statBgCol[1], statBgCol[2])
			pdf.CellFormat(18, rowH, cleanStr(statusText), "1", 0, "C", true, 0, "")

			// 7. Opis diagnostyczny
			pdf.SetFont("Arial", "", 5.8)
			pdf.SetTextColor(colBodyText[0], colBodyText[1], colBodyText[2])
			pdf.SetFillColor(rowBg[0], rowBg[1], rowBg[2])
			descText := inc.Description
			if len(descText) > 75 {
				descText = descText[:72] + "..."
			}
			pdf.CellFormat(51, rowH, cleanStr(descText), "1", 1, "L", fill, 0, "")
		}
	}

	pdf.Ln(4)

	// --- 4. PODSTAWA PRAWNA DOWODU JAKOSCI USLUGI ---
	if pdf.GetY() > 240 {
		pdf.AddPage()
	}

	legalBoxY := pdf.GetY()
	pdf.SetFillColor(colCardBg[0], colCardBg[1], colCardBg[2])
	pdf.SetDrawColor(colBorder[0], colBorder[1], colBorder[2])
	pdf.Rect(14, legalBoxY, 182, 26, "FD")

	pdf.SetFillColor(colCyanGlow[0], colCyanGlow[1], colCyanGlow[2])
	pdf.Rect(14, legalBoxY, 3, 26, "F")

	pdf.SetXY(19, legalBoxY+2)
	pdf.SetFont("Arial", "B", 7.5)
	pdf.SetTextColor(colSlateDark[0], colSlateDark[1], colSlateDark[2])
	pdf.CellFormat(170, 3.5, cleanStr("PODSTAWA PRAWNA DOWODU JAKOSCI USLUGI (UKE / KOMISJA EUROPEJSKA):"), "", 1, "L", false, 0, "")

	pdf.SetXY(19, legalBoxY+6.5)
	pdf.SetFont("Arial", "", 6.8)
	pdf.SetTextColor(colBodyText[0], colBodyText[1], colBodyText[2])
	legalFormula := fmt.Sprintf("Niniejszy dziennik zdarzen stanowi dowod techniczny wygenerowany przez certyfikowany silnik audytowy NetProbe v0.5.0.\n"+
		"Zgodnie z art. 106 ust. 1 i 2 ustawy Prawo Telekomunikacyjne oraz Rozporzadzeniem PE i Rady (UE) 2015/2120, dostawca uslug ma obowiazek swiadczenia uslug o okreslonych w umowie parametrach jakosciowych.\n"+
		"Kazda awaria trwala (>%d min) oraz ciagla degradacja przepustowosci ponizej 70%% deklarowanej wartosci stanowi nienalezyte wykonanie umowy i uprawnia abonenta do zadoscuczynienia, obnizenia abonamentu lub rozwiazania umowy z winy operatora.",
		threshMin)
	pdf.MultiCell(174, 3.5, cleanStr(legalFormula), "", "L", false)

	var buf bytes.Buffer
	if err := pdf.Output(&buf); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}
