// NetProbe Cyber-Telemetry Engine v0.7.0
let currentRange = '24h';
let pingChart = null;
let lossChart = null;
let speedChart = null;
let modalPingChart = null;
let modalLossChart = null;
let modalSpeedChart = null;

let cachedSeriesPoints = [];
let cachedSummary = null;
let cachedSettings = null;
let cachedSpeedtests = [];
let activeModalFilter = 'all';
let currentIncidentClass = 'all';
let isSpeedtestRunning = false;
let isBufferbloatRunning = false;
let isAuditRunning = false;
let currentAuditRange = '24h';
let auditPollTimer = null;
let cachedBufferbloat = null;
let cachedDNSStats = [];
let expandedMtrRuns = new Set();
let cachedIncidents = [];
let evtSearchQuery = '';
let pingChartMode = 'lines'; // 'lines' or 'smoke'
let smokePingTarget = 'dns'; // 'dns', 'nearest', 'router', 'custom'

document.addEventListener('DOMContentLoaded', () => {
  initTheme();
  initCharts();
  setupEventListeners();
  refreshAll();
  checkAppUpdate();
  
  // Fast telemetry poll (5s)
  setInterval(fetchStatus, 5000);
  // Full series & charts refresh (15s)
  setInterval(refreshAll, 15000);
});

function setupEventListeners() {
  // Range Switch Pills
  const pills = document.querySelectorAll('.pill-btn');
  pills.forEach(pill => {
    pill.addEventListener('click', () => {
      pills.forEach(p => p.classList.remove('active'));
      pill.classList.add('active');
      currentRange = pill.dataset.range;
      refreshAll();
    });
  });

  // Action Buttons
  document.getElementById('runSpeedtestBtn').addEventListener('click', () => {
    const sel = document.getElementById('quickSpeedtestEngineSelect');
    const engine = sel ? sel.value : 'ookla';
    runSpeedtest(engine);
  });

  document.querySelectorAll('.modal-run-engine-btn').forEach(btn => {
    btn.addEventListener('click', () => {
      const eng = btn.getAttribute('data-engine') || 'ookla';
      runSpeedtest(eng);
    });
  });
  document.getElementById('runMtrBtn').addEventListener('click', () => {
    const sel = document.getElementById('mtrTargetSelect');
    runMTR(sel ? sel.value : '');
  });

  const secMtrBtn = document.getElementById('sectionRunMtrBtn');
  if (secMtrBtn) {
    secMtrBtn.addEventListener('click', () => {
      const sel = document.getElementById('mtrTargetSelect');
      runMTR(sel ? sel.value : '');
    });
  }

  // Events / Incidents Ledger Buttons
  const eventsBtn = document.getElementById('openEventsBtn');
  if (eventsBtn) eventsBtn.addEventListener('click', () => openModal('modalEvents'));

  const quickEventsBtn = document.getElementById('quickOpenEventsBtn');
  if (quickEventsBtn) quickEventsBtn.addEventListener('click', () => openModal('modalEvents'));

  const sideEventsBtn = document.getElementById('sideOpenEventsBtn');
  if (sideEventsBtn) sideEventsBtn.addEventListener('click', () => openModal('modalEvents'));

  const exportEventsBtn = document.getElementById('exportEventsBtn');
  if (exportEventsBtn) {
    exportEventsBtn.addEventListener('click', () => {
      window.location.href = `/api/export/csv?range=14d`;
    });
  }

  const exportEventsPdfBtn = document.getElementById('exportEventsPdfBtn');
  if (exportEventsPdfBtn) {
    exportEventsPdfBtn.addEventListener('click', () => {
      window.location.href = `/api/export/pdf/events?class=${currentIncidentClass}&search=${encodeURIComponent(evtSearchQuery)}`;
    });
  }

  const evtSearch = document.getElementById('evtSearchInput');
  if (evtSearch) {
    evtSearch.addEventListener('input', (e) => {
      evtSearchQuery = e.target.value.trim();
      filterAndRenderEventsTable();
    });
  }

  const bbBtn = document.getElementById('runBufferbloatBtn');
  if (bbBtn) bbBtn.addEventListener('click', runBufferbloat);
  const bbModalBtn = document.getElementById('bbModalRunBtn');
  if (bbModalBtn) bbModalBtn.addEventListener('click', runBufferbloat);

  // KPI Ribbon Cells - click to open corresponding analytics/history modal
  const pingCell = document.getElementById('ribbonPingCell');
  if (pingCell) pingCell.addEventListener('click', () => openModal('modalPing'));

  const jitterCell = document.getElementById('ribbonJitterCell');
  if (jitterCell) jitterCell.addEventListener('click', () => openModal('modalPing'));

  const lossCell = document.getElementById('ribbonLossCell');
  if (lossCell) lossCell.addEventListener('click', () => openModal('modalLoss'));

  const speedCell = document.getElementById('ribbonSpeedCell');
  if (speedCell) speedCell.addEventListener('click', () => openModal('modalSpeed'));

  const dnsCell = document.getElementById('ribbonDnsCell');
  if (dnsCell) dnsCell.addEventListener('click', () => openModal('modalDNS'));

  const mosCell = document.getElementById('ribbonMosCell');
  if (mosCell) mosCell.addEventListener('click', () => openModal('modalPing'));

  const bbCell = document.getElementById('ribbonBufferbloatCell');
  if (bbCell) bbCell.addEventListener('click', () => openModal('modalBufferbloat'));

  document.getElementById('exportCsvBtn').addEventListener('click', () => {
    window.location.href = `/api/export/csv?range=${currentRange}`;
  });
  document.getElementById('refreshGeoBtn').addEventListener('click', refreshGeo);
  document.getElementById('addTargetForm').addEventListener('submit', addTarget);

  // Knowledge Base Modal
  const kbBtn = document.getElementById('openKnowledgeBtn');
  if (kbBtn) {
    kbBtn.addEventListener('click', () => openModal('modalKnowledge'));
  }

  // Incident Filter Tabs
  document.querySelectorAll('.inc-tab-btn').forEach(btn => {
    btn.addEventListener('click', () => {
      document.querySelectorAll('.inc-tab-btn').forEach(b => b.classList.remove('active'));
      btn.classList.add('active');
      currentIncidentClass = btn.dataset.class || 'all';
      fetchIncidents();
    });
  });

  // Settings Modal Open / Close
  document.getElementById('openSettingsBtn').addEventListener('click', openSettingsModal);
  document.getElementById('settingsForm').addEventListener('submit', saveSettings);
  document.getElementById('setNominalDown').addEventListener('input', updateCalcLivePreview);
  const btnTestTG = document.getElementById('btnTestTrafficGuard');
  if (btnTestTG) btnTestTG.addEventListener('click', testTrafficGuardLive);
  const btnTestWH = document.getElementById('btnTestWebhook');
  if (btnTestWH) btnTestWH.addEventListener('click', testWebhookLive);

  // Protocol Health Strip on-demand triggers
  const pMtu = document.getElementById('protoMtuWrap');
  if (pMtu) pMtu.addEventListener('click', async () => {
    const badge = document.getElementById('protoMtuBadge');
    if (badge) badge.innerText = 'Sondowanie...';
    await fetch('/api/pmtud/run', { method: 'POST' });
    await fetchProtocolHealth();
  });
  const pDs = document.getElementById('protoDualStackWrap');
  if (pDs) pDs.addEventListener('click', async () => {
    const badge = document.getElementById('protoDualStackBadge');
    if (badge) badge.innerText = 'Sprawdzanie...';
    await fetch('/api/dualstack/run', { method: 'POST' });
    await fetchProtocolHealth();
  });
  const pDns = document.getElementById('protoDnsSecWrap');
  if (pDns) pDns.addEventListener('click', async () => {
    const badge = document.getElementById('protoDnsSecBadge');
    if (badge) badge.innerText = 'Audyt...';
    await fetch('/api/dns/security/run', { method: 'POST' });
    await fetchProtocolHealth();
  });
  const pUdp = document.getElementById('protoUdpWrap');
  if (pUdp) pUdp.addEventListener('click', async () => {
    const badge = document.getElementById('protoUdpBadge');
    if (badge) badge.innerText = 'Testowanie...';
    await fetch('/api/udp/probe', { method: 'POST' });
    await fetchProtocolHealth();
  });

  // Ping Stats Grid Layout Toggle (1 Rząd vs 2 Rzędy 4x2)
  const btnGrid8 = document.getElementById('btnStatsGrid8');
  const btnGrid4 = document.getElementById('btnStatsGrid4');
  const pingStatsGrid = document.getElementById('pingDeepStatsGrid');

  const applyStatsLayout = (mode) => {
    if (!pingStatsGrid) return;
    if (mode === '8') {
      pingStatsGrid.classList.remove('grid-4x2');
      pingStatsGrid.classList.add('grid-8x1');
      if (btnGrid8) btnGrid8.classList.add('active');
      if (btnGrid4) btnGrid4.classList.remove('active');
    } else {
      pingStatsGrid.classList.remove('grid-8x1');
      pingStatsGrid.classList.add('grid-4x2');
      if (btnGrid8) btnGrid8.classList.remove('active');
      if (btnGrid4) btnGrid4.classList.add('active');
    }
    localStorage.setItem('netprobe_ping_stats_layout', mode);
  };

  if (btnGrid8) btnGrid8.addEventListener('click', () => applyStatsLayout('8'));
  if (btnGrid4) btnGrid4.addEventListener('click', () => applyStatsLayout('4'));
  const savedStatsLayout = localStorage.getItem('netprobe_ping_stats_layout') || '4';
  applyStatsLayout(savedStatsLayout);

  // Audit & PDF Export Buttons
  const runAuditBtn = document.getElementById('btnRunFullAudit');
  if (runAuditBtn) runAuditBtn.addEventListener('click', runFullAudit);

  const openAuditHistBtn = document.getElementById('btnOpenAuditHistory');
  if (openAuditHistBtn) openAuditHistBtn.addEventListener('click', openAuditHistoryModal);

  const expHistPdfBtn = document.getElementById('btnExportHistoryPdf');
  if (expHistPdfBtn) expHistPdfBtn.addEventListener('click', exportHistoryPDF);

  const histDownloadBtn = document.getElementById('historyDownloadPdfBtn');
  if (histDownloadBtn) histDownloadBtn.addEventListener('click', exportHistoryPDF);

  const auditDismiss = document.getElementById('auditDismissBtn');
  if (auditDismiss) auditDismiss.addEventListener('click', () => closeModal('modalAuditProgress'));

  const auditRefresh = document.getElementById('auditRefreshBtn');
  if (auditRefresh) auditRefresh.addEventListener('click', () => fetchAuditHistory(currentAuditRange));

  // Audit History Range Tabs
  document.querySelectorAll('[data-audit-range]').forEach(btn => {
    btn.addEventListener('click', () => {
      document.querySelectorAll('[data-audit-range]').forEach(b => b.classList.remove('active'));
      btn.classList.add('active');
      currentAuditRange = btn.dataset.auditRange;
      fetchAuditHistory(currentAuditRange);
    });
  });

  // Modal Expand Buttons (⛶ PEŁNY WIDOK)
  document.querySelectorAll('.btn-expand').forEach(btn => {
    btn.addEventListener('click', () => {
      const modalId = btn.dataset.modal;
      openModal(modalId);
    });
  });

  // Modal Close buttons & Backdrop clicks
  document.querySelectorAll('[data-close]').forEach(btn => {
    btn.addEventListener('click', () => {
      closeModal(btn.dataset.close);
    });
  });
  document.querySelectorAll('.modal-overlay').forEach(overlay => {
    let isMouseDownDirectlyOnOverlay = false;

    // Track where mousedown initiated to prevent closing when user selects text inside the modal and drags mouse outside
    overlay.addEventListener('mousedown', (e) => {
      isMouseDownDirectlyOnOverlay = (e.target === overlay);
    });

    overlay.addEventListener('click', (e) => {
      if (e.target === overlay && isMouseDownDirectlyOnOverlay) {
        if (overlay.classList.contains('modal-blocking') && isAuditRunning) {
          return; // Do not dismiss while test is actively running!
        }
        closeModal(overlay.id);
      }
      isMouseDownDirectlyOnOverlay = false;
    });
  });

  // Modal Ping Target Filter Chips
  document.querySelectorAll('#pingTargetFilterBar .chip-btn').forEach(btn => {
    btn.addEventListener('click', () => {
      document.querySelectorAll('#pingTargetFilterBar .chip-btn').forEach(b => b.classList.remove('active'));
      btn.classList.add('active');
      activeModalFilter = btn.dataset.filter;
      updateModalPingView();
    });
  });

  // Custom MTR Trigger in Modal
  document.getElementById('modalRunMtrBtn').addEventListener('click', () => {
    const target = document.getElementById('modalMtrTargetInput').value.trim();
    if (target) {
      triggerCustomMTR(target);
    }
  });
}

// -------------------------------------------------------------------
// High-Tech Industrial Chart.js Plugins & Indicators
// -------------------------------------------------------------------
const lossStatusPlugin = {
  id: 'lossStatusPlugin',
  afterDraw(chart) {
    const { ctx, chartArea } = chart;
    if (!chartArea) return;
    const { left, top, right, bottom, width, height } = chartArea;
    const dataset = chart.data.datasets[0];
    const data = dataset ? dataset.data : [];

    if (!data || data.length === 0) {
      ctx.save();
      ctx.textAlign = 'center';
      ctx.textBaseline = 'middle';
      ctx.fillStyle = '#64748b';
      ctx.font = '11px ui-monospace, monospace';
      ctx.fillText('Brak próbek w wybranym oknie czasowym', left + width / 2, top + height / 2);
      ctx.restore();
      return;
    }

    let maxLoss = 0;
    for (let i = 0; i < data.length; i++) {
      if (data[i] > maxLoss) maxLoss = data[i];
    }

    if (maxLoss === 0) {
      ctx.save();
      // Draw subtle green zero baseline across the bottom
      ctx.beginPath();
      ctx.strokeStyle = 'rgba(16, 185, 129, 0.4)';
      ctx.lineWidth = 2;
      ctx.moveTo(left, bottom - 1);
      ctx.lineTo(right, bottom - 1);
      ctx.stroke();

      // Draw centered status pill
      const text = '🟢 100% dostarczonych pakietów (0.00% strat)';
      ctx.font = '600 11px Inter, system-ui, sans-serif';
      const textWidth = ctx.measureText(text).width;
      const pillWidth = textWidth + 24;
      const pillHeight = 26;
      const pillX = left + (width - pillWidth) / 2;
      const pillY = top + (height - pillHeight) / 2;

      ctx.fillStyle = 'rgba(16, 185, 129, 0.08)';
      ctx.strokeStyle = 'rgba(16, 185, 129, 0.3)';
      ctx.lineWidth = 1;
      
      if (ctx.roundRect) {
        ctx.beginPath();
        ctx.roundRect(pillX, pillY, pillWidth, pillHeight, 6);
        ctx.fill();
        ctx.stroke();
      } else {
        ctx.fillRect(pillX, pillY, pillWidth, pillHeight);
        ctx.strokeRect(pillX, pillY, pillWidth, pillHeight);
      }

      ctx.textAlign = 'center';
      ctx.textBaseline = 'middle';
      ctx.fillStyle = '#10b981';
      ctx.fillText(text, left + width / 2, top + height / 2);
      ctx.restore();
    }
  }
};

const speedStatusPlugin = {
  id: 'speedStatusPlugin',
  afterDraw(chart) {
    const { ctx, chartArea } = chart;
    if (!chartArea) return;
    const { left, top, width, height } = chartArea;
    const dataset = chart.data.datasets[0];
    const data = dataset ? dataset.data : [];

    if (!data || data.length === 0) {
      ctx.save();
      ctx.textAlign = 'center';
      ctx.textBaseline = 'middle';

      ctx.font = '600 11px Inter, system-ui, sans-serif';
      ctx.fillStyle = '#94a3b8';
      ctx.fillText('Brak zarejestrowanych pomiarów prędkości w tym oknie', left + width / 2, top + height / 2 - 10);

      ctx.font = '10px ui-monospace, monospace';
      ctx.fillStyle = '#64748b';
      ctx.fillText('Uruchom test u góry („TEST PRĘDKOŚCI”) lub zaczekaj na cykl', left + width / 2, top + height / 2 + 10);
      ctx.restore();
    }
  }
};

// -------------------------------------------------------------------
// High-Tech Industrial Chart.js Setup
// -------------------------------------------------------------------
function initCharts() {
  const chartOptionsBase = {
    responsive: true,
    maintainAspectRatio: false,
    spanGaps: true,
    color: '#808a9d',
    interaction: {
      mode: 'index',
      intersect: false,
    },
    scales: {
      x: {
        grid: { color: 'rgba(255, 255, 255, 0.03)' },
        ticks: { color: '#64748b', font: { family: 'ui-monospace, monospace', size: 10 }, maxTicksLimit: 12 }
      },
      y: {
        grid: { color: 'rgba(255, 255, 255, 0.04)' },
        ticks: { color: '#808a9d', font: { family: 'ui-monospace, monospace', size: 11 } }
      }
    },
    plugins: {
      legend: { display: false },
      tooltip: {
        backgroundColor: '#111318',
        borderColor: '#20242e',
        borderWidth: 1,
        titleColor: '#ffffff',
        titleFont: { family: 'ui-monospace, monospace', size: 11 },
        bodyColor: '#cbd5e1',
        bodyFont: { family: 'ui-monospace, monospace', size: 11 },
        padding: 10
      }
    }
  };

  // 1. Master Ping Latency Canvas
  const ctxPing = document.getElementById('pingChart').getContext('2d');
  pingChart = new Chart(ctxPing, {
    type: 'line',
    data: {
      labels: [],
      datasets: [
        { label: 'Router domowy', data: [], borderColor: '#10b981', backgroundColor: 'rgba(16, 185, 129, 0.05)', tension: 0.15, pointRadius: 0, pointHitRadius: 6, borderWidth: 2, spanGaps: false },
        { label: 'Najbliższy węzeł', data: [], borderColor: '#38bdf8', backgroundColor: 'rgba(56, 189, 248, 0.05)', tension: 0.15, pointRadius: 0, pointHitRadius: 6, borderWidth: 2, spanGaps: false },
        { label: 'Google (8.8.8.8)', data: [], borderColor: '#a855f7', backgroundColor: 'rgba(168, 85, 247, 0.05)', tension: 0.15, pointRadius: 0, pointHitRadius: 6, borderWidth: 2, spanGaps: false },
        { label: 'Cloudflare (1.1.1.1)', data: [], borderColor: '#ec4899', backgroundColor: 'rgba(236, 72, 153, 0.05)', tension: 0.15, pointRadius: 0, pointHitRadius: 6, borderWidth: 2, spanGaps: false },
        { label: 'Quad9 (9.9.9.9)', data: [], borderColor: '#2dd4bf', backgroundColor: 'rgba(45, 212, 191, 0.05)', tension: 0.15, pointRadius: 0, pointHitRadius: 6, borderWidth: 2, spanGaps: false },
        { label: 'Własne cele', data: [], borderColor: '#f59e0b', backgroundColor: 'rgba(245, 158, 11, 0.05)', tension: 0.15, pointRadius: 0, pointHitRadius: 6, borderWidth: 1.5, borderDash: [3, 3], spanGaps: false }
      ]
    },
    options: {
      ...chartOptionsBase,
      interaction: {
        mode: 'nearest',
        axis: 'xy',
        intersect: false,
      },
      plugins: {
        ...chartOptionsBase.plugins,
        tooltip: {
          ...chartOptionsBase.plugins.tooltip,
          callbacks: {
            label: (ctx) => `${ctx.dataset.label}: ${ctx.parsed.y !== null ? ctx.parsed.y.toFixed(1) : '--'} ms`
          }
        }
      },
      scales: {
        ...chartOptionsBase.scales,
        y: {
          ...chartOptionsBase.scales.y,
          title: { display: true, text: 'RTT [ms]', color: '#64748b', font: { family: 'ui-monospace, monospace' } },
          beginAtZero: true
        }
      }
    }
  });

  // 2. Packet Loss Bar Chart
  const ctxLoss = document.getElementById('lossChart').getContext('2d');
  lossChart = new Chart(ctxLoss, {
    type: 'bar',
    data: {
      labels: [],
      datasets: [{ label: 'Utrata pakietów (%)', data: [], backgroundColor: '#ef4444', borderRadius: 2 }]
    },
    plugins: [lossStatusPlugin],
    options: {
      ...chartOptionsBase,
      plugins: {
        ...chartOptionsBase.plugins,
        tooltip: {
          callbacks: {
            label: function(context) {
              const val = context.parsed.y;
              if (val === 100) return 'Utrata: 100% (Brak odpowiedzi ICMP / Timeout)';
              return `Utrata: ${val.toFixed(1)}% pakietów`;
            },
            afterLabel: function(context) {
              return 'Próba: 3 pakiety echo wysłane do węzła';
            }
          }
        }
      },
      scales: {
        ...chartOptionsBase.scales,
        y: {
          ...chartOptionsBase.scales.y,
          title: { display: true, text: 'Loss %', color: '#64748b', font: { family: 'ui-monospace, monospace' } },
          min: 0,
          max: 100
        }
      }
    }
  });

  // 3. Speedtest Throughput Chart
  const ctxSpeed = document.getElementById('speedChart').getContext('2d');
  speedChart = new Chart(ctxSpeed, {
    type: 'bar',
    data: {
      labels: [],
      datasets: [
        { label: 'Download (Mbps)', data: [], backgroundColor: '#3b82f6', borderRadius: 3 },
        { label: 'Upload (Mbps)', data: [], backgroundColor: '#8b5cf6', borderRadius: 3 }
      ]
    },
    plugins: [speedStatusPlugin],
    options: {
      ...chartOptionsBase,
      scales: {
        ...chartOptionsBase.scales,
        y: {
          ...chartOptionsBase.scales.y,
          title: { display: true, text: 'Mbps', color: '#64748b', font: { family: 'ui-monospace, monospace' } },
          beginAtZero: true
        }
      }
    }
  });
}

// -------------------------------------------------------------------
// Refresh Master Orchestrator
// -------------------------------------------------------------------
async function refreshAll() {
  document.getElementById('lastUpdated').innerText = `AKTUALIZACJA: ${new Date().toLocaleTimeString('pl-PL')}`;
  await Promise.all([
    fetchStatus(),
    fetchSummary(),
    fetchSeries(),
    fetchSpeedtests(),
    fetchIncidents(),
    fetchMTR(),
    fetchTargets(),
    fetchSettings(),
    fetchBufferbloatHistory(),
    fetchDNSComparison(),
    fetchProtocolHealth()
  ]);
}

async function fetchProtocolHealth() {
  try {
    const [pmtudRes, dsRes, dnsSecRes, udpRes, httpRes] = await Promise.all([
      fetch('/api/pmtud/latest').then(r => r.json()).catch(() => null),
      fetch('/api/dualstack/latest').then(r => r.json()).catch(() => null),
      fetch('/api/dns/security').then(r => r.json()).catch(() => null),
      fetch('/api/udp/latest').then(r => r.json()).catch(() => null),
      fetch('/api/http/latest?limit=6').then(r => r.json()).catch(() => null)
    ]);

    const mtuBadge = document.getElementById('protoMtuBadge');
    if (mtuBadge && pmtudRes) {
      if (pmtudRes.status === 'PENDING') {
        mtuBadge.innerText = 'Oczekiwanie...';
        mtuBadge.style.color = 'var(--text-muted)';
      } else if (pmtudRes.detected_mtu >= 1500) {
        mtuBadge.innerText = `${pmtudRes.detected_mtu} B (OK)`;
        mtuBadge.style.color = 'var(--accent-emerald)';
      } else if (pmtudRes.detected_mtu > 0) {
        mtuBadge.innerText = `${pmtudRes.detected_mtu} B (${pmtudRes.status})`;
        mtuBadge.style.color = 'var(--accent-amber)';
      } else {
        mtuBadge.innerText = pmtudRes.status || 'BLACKHOLE';
        mtuBadge.style.color = 'var(--accent-crimson)';
      }
      if (pmtudRes.diagnosis) mtuBadge.title = pmtudRes.diagnosis;
    }

    const dsBadge = document.getElementById('protoDualStackBadge');
    if (dsBadge && dsRes) {
      if (dsRes.status === 'PENDING') {
        dsBadge.innerText = 'Oczekiwanie...';
        dsBadge.style.color = 'var(--text-muted)';
      } else if (dsRes.verdict === 'DUAL_STACK_OK') {
        dsBadge.innerText = 'IPv4 + IPv6 OK';
        dsBadge.style.color = 'var(--accent-emerald)';
      } else if (dsRes.verdict === 'IPV4_ONLY_HOST') {
        dsBadge.innerText = 'IPv4 OK (brak IPv6 na hoście)';
        dsBadge.style.color = 'var(--accent-cyan)';
      } else if (dsRes.verdict === 'IPV6_HANGING') {
        dsBadge.innerText = '⚠️ IPv6 WISI (Blackhole)';
        dsBadge.style.color = 'var(--accent-crimson)';
      } else {
        dsBadge.innerText = dsRes.verdict || '--';
        dsBadge.style.color = 'var(--accent-amber)';
      }
      if (dsRes.diagnosis) dsBadge.title = dsRes.diagnosis;
    }

    const dnsBadge = document.getElementById('protoDnsSecBadge');
    if (dnsBadge && dnsSecRes) {
      if (dnsSecRes.verdict === 'PENDING') {
        dnsBadge.innerText = 'Oczekiwanie...';
        dnsBadge.style.color = 'var(--text-muted)';
      } else if (dnsSecRes.hijack_detected) {
        dnsBadge.innerText = `🚨 ${dnsSecRes.verdict}`;
        dnsBadge.style.color = 'var(--accent-crimson)';
      } else if (dnsSecRes.dnssec_supported) {
        dnsBadge.innerText = 'DNSSEC OK (Czysty)';
        dnsBadge.style.color = 'var(--accent-emerald)';
      } else {
        dnsBadge.innerText = 'Brak AD (Brak hijacking)';
        dnsBadge.style.color = 'var(--accent-amber)';
      }
      if (dnsSecRes.diagnosis) dnsBadge.title = dnsSecRes.diagnosis;
    }

    const udpBadge = document.getElementById('protoUdpBadge');
    if (udpBadge && udpRes) {
      if (udpRes.status === 'PENDING') {
        udpBadge.innerText = 'Kliknij test';
        udpBadge.style.color = 'var(--text-muted)';
      } else {
        const lossStr = (udpRes.packet_loss_percent || 0).toFixed(1);
        const jitStr = (udpRes.jitter_ms || 0).toFixed(2);
        udpBadge.innerText = `±${jitStr} ms (${lossStr}% strat)`;
        udpBadge.style.color = udpRes.packet_loss_percent > 2 ? 'var(--accent-crimson)' : 'var(--accent-emerald)';
        udpBadge.title = `Wysłano: ${udpRes.packets_sent}, Odebrano: ${udpRes.packets_received}, OOO: ${udpRes.out_of_order_count}, Burst: ${udpRes.max_burst_loss}`;
      }
    }

    const httpBody = document.getElementById('httpPhasesBody');
    if (httpBody && Array.isArray(httpRes)) {
      if (httpRes.length === 0) {
        httpBody.innerHTML = '<tr><td colspan="7" class="matrix-empty">Brak zarejestrowanych próbek HTTP/TLS.</td></tr>';
      } else {
        httpBody.innerHTML = httpRes.map(h => {
          const stColor = h.success ? '#10b981' : '#ef4444';
          return `
            <tr>
              <td class="mono" style="color:#f1f5f9;">${h.url}</td>
              <td class="mono" style="color:${stColor}; font-weight:700;">${h.status_code || 'ERR'}</td>
              <td class="mono" style="color:#94a3b8;">${(h.dns_ms || 0).toFixed(1)} ms</td>
              <td class="mono" style="color:#38bdf8;">${(h.tcp_connect_ms || 0).toFixed(1)} ms</td>
              <td class="mono" style="color:#a855f7;">${(h.tls_handshake_ms || 0).toFixed(1)} ms</td>
              <td class="mono" style="color:#10b981;">${(h.ttfb_ms || 0).toFixed(1)} ms</td>
              <td class="mono" style="color:#f1f5f9; font-weight:700;">${(h.duration_ms || 0).toFixed(1)} ms</td>
            </tr>
          `;
        }).join('');
      }
    }
  } catch (err) {
    console.error('Protocol health fetch error:', err);
  }
}

// 1. Telemetry Status & Visual Topology
async function fetchStatus() {
  try {
    const res = await fetch('/api/status');
    const data = await res.json();

    const statusTag = document.getElementById('globalStatusTag');
    const statusText = document.getElementById('globalStatusText');
    const banner = document.getElementById('incidentBanner');

    if (data.status === 'ONLINE') {
      statusTag.className = 'global-status-tag';
      statusText.innerText = 'STAN: POŁĄCZENIE OPTYMALNE';
      banner.classList.add('hidden');
    } else if (data.status === 'OUTAGE') {
      statusTag.className = 'global-status-tag metric-err';
      statusText.innerText = 'STAN: AWARIA POŁĄCZENIA';
      banner.classList.remove('hidden');
    } else {
      statusTag.className = 'global-status-tag metric-warn';
      statusText.innerText = `STAN: ${data.status} (DEGRADACJA)`;
      banner.classList.remove('hidden');
    }

    if (data.active_incident) {
      document.getElementById('incidentTitle').innerText = `ZAKŁÓCENIE: ${data.active_incident.incident_type}`;
      document.getElementById('incidentDesc').innerText = data.active_incident.description;
      document.getElementById('incidentCauseBadge').innerText = 
        data.active_incident.root_cause === 'ISP_WAN' ? 'AWARIA PO STRONIE ISP' : 'PROBLEM W SIECI LOKALNEJ / WI-FI';
    }

    const geo = data.geo || {};
    if (geo.public_ip) {
      document.getElementById('geoIP').innerText = geo.public_ip;
      document.getElementById('geoISP').innerText = geo.isp || 'Dostawca ISP';
      let nodeDist = geo.nearest_distance_km ? ` (~${geo.nearest_distance_km.toFixed(0)} km)` : '';
      document.getElementById('geoNode').innerText = `${geo.nearest_server || 'Warszawa'}${nodeDist}`;
      document.getElementById('topoIspName').innerText = `${geo.isp || 'ISP'} (${geo.city || 'Warszawa'})`;
    }

    if (data.router_ip) {
      document.getElementById('topoRouterIP').innerText = data.router_ip;
    }

    // Sampling telemetry pill & footer status
    if (data.sampling) {
      const pill = document.getElementById('samplingPill');
      const pillDot = document.getElementById('samplingPillDot');
      const pillText = document.getElementById('samplingPillText');
      if (pill && pillDot && pillText) {
        if (data.sampling.is_night_mode) {
          pill.classList.add('night-mode');
          pillDot.innerText = '🌙';
          pillText.innerText = `Noc (${data.sampling.night_start_hour}:00-${data.sampling.night_end_hour}:00): co ${formatIntervalDesc(data.sampling.night_interval_sec)}`;
        } else {
          pill.classList.remove('night-mode');
          pillDot.innerText = '☀️';
          pillText.innerText = `Dzień: co ${formatIntervalDesc(data.sampling.day_interval_sec)}`;
        }
      }
      const footerDaemon = document.getElementById('daemonStatusText');
      if (footerDaemon) {
        footerDaemon.innerText = `NETPROBE // ${data.sampling.status_text.toUpperCase()} // RETENCJA: 14 DNI`;
      }
    }

    isSpeedtestRunning = data.speedtest_running;
    const stBtn = document.getElementById('runSpeedtestBtn');
    const modalIndicator = document.getElementById('modalSpeedRunningIndicator');
    const modalBtns = document.querySelectorAll('.modal-run-engine-btn');
    if (isSpeedtestRunning) {
      if (stBtn) {
        stBtn.disabled = true;
        stBtn.innerHTML = '<span class="btn-dot pulse-blue"></span> TEST W TOKU...';
      }
      if (modalIndicator) modalIndicator.classList.remove('hidden');
      modalBtns.forEach(b => { b.disabled = true; });
    } else {
      if (stBtn) {
        stBtn.disabled = false;
        stBtn.innerHTML = '<span class="btn-dot pulse-blue"></span> TEST PRĘDKOŚCI';
      }
      if (modalIndicator) modalIndicator.classList.add('hidden');
      modalBtns.forEach(b => { b.disabled = false; });
    }

    // Bufferbloat button status sync
    isBufferbloatRunning = data.bufferbloat_running;
    const bbBtn = document.getElementById('runBufferbloatBtn');
    const bbModalBtn = document.getElementById('bbModalRunBtn');
    if (isBufferbloatRunning) {
      if (bbBtn) {
        bbBtn.disabled = true;
        bbBtn.innerHTML = '<span class="btn-dot pulse-purple"></span> TEST W TOKU...';
      }
      if (bbModalBtn) {
        bbModalBtn.disabled = true;
        bbModalBtn.innerText = 'TEST W TOKU (PROSIMY CZEKAĆ)...';
      }
    } else {
      if (bbBtn) {
        bbBtn.disabled = false;
        bbBtn.innerHTML = '<span class="btn-dot pulse-purple"></span> BUFFERBLOAT';
      }
      if (bbModalBtn) {
        bbModalBtn.disabled = false;
        bbModalBtn.innerText = '▶ URUCHOM TEST BUFFERBLOAT';
      }
    }

    // Full Audit button status sync
    const auditBtn = document.getElementById('btnRunFullAudit');
    if (data.audit_running) {
      if (auditBtn) {
        auditBtn.disabled = true;
        auditBtn.innerText = '📑 AUDYT W TOKU...';
      }
    } else {
      if (auditBtn) {
        auditBtn.disabled = false;
        auditBtn.innerText = '📑 PEŁNY AUDYT + PDF';
      }
    }
  } catch (err) {
    console.error('Fetch status error:', err);
  }
}

function formatAgeInfo(tsStr) {
  if (!tsStr) return null;
  const d = new Date(tsStr);
  if (Number.isNaN(d.getTime())) return null;
  const diffSec = Math.max(0, Math.floor((Date.now() - d.getTime()) / 1000));
  let label;
  if (diffSec < 60) label = '<1 min temu';
  else if (diffSec < 3600) label = `${Math.floor(diffSec / 60)} min temu`;
  else if (diffSec < 86400) label = `${Math.floor(diffSec / 3600)} godz. temu`;
  else label = `${Math.floor(diffSec / 86400)} d temu`;

  const exact = d.toLocaleTimeString('pl-PL', { hour: '2-digit', minute: '2-digit', second: '2-digit' });
  return { label, exact };
}

function applyTileHintWithAge(hintId, ageId, cellId, baseText, tsStr) {
  const hintEl = document.getElementById(hintId);
  const ageEl = document.getElementById(ageId);
  const cellEl = document.getElementById(cellId);
  const age = formatAgeInfo(tsStr);
  if (hintEl) {
    hintEl.innerText = baseText;
  }
  if (ageEl) {
    ageEl.innerText = age ? `⏱ ${age.label}` : '--';
  }
  if (cellEl) {
    if (!cellEl.dataset.baseTitle) cellEl.dataset.baseTitle = cellEl.title || '';
    cellEl.title = age
      ? `${cellEl.dataset.baseTitle}\nOstatni pomiar: ${age.exact} (${age.label})`
      : cellEl.dataset.baseTitle;
  }
}

// 2. Summary KPI Ribbon
async function fetchSummary() {
  try {
    const res = await fetch(`/api/summary?range=${currentRange}`);
    cachedSummary = await res.json();
    const data = cachedSummary;

    document.getElementById('kpiAvgPing').innerText = `${data.avg_ping_ms.toFixed(1)} ms`;
    applyTileHintWithAge('kpiPingDetail', 'kpiPingAge', 'ribbonPingCell', `min: ${data.min_ping_ms.toFixed(1)} / max: ${data.max_ping_ms.toFixed(1)} ms`, data.last_ping_at);
    document.getElementById('kpiAvgJitter').innerText = `±${data.avg_jitter_ms.toFixed(1)} ms`;
    applyTileHintWithAge('kpiJitterHint', 'kpiJitterAge', 'ribbonJitterCell', 'Stabilność pakietów', data.last_ping_at);
    document.getElementById('kpiPacketLoss').innerText = `${data.avg_packet_loss.toFixed(2)}%`;
    applyTileHintWithAge('kpiUptime', 'kpiLossAge', 'ribbonLossCell', `Uptime: ${data.uptime_percent.toFixed(2)}% (${data.outage_incidents} awarii)`, data.last_ping_at);
    if (data.avg_dns_duration_ms > 0) {
      document.getElementById('kpiDNS').innerText = `${data.avg_dns_duration_ms.toFixed(1)} ms`;
    } else {
      document.getElementById('kpiDNS').innerText = `-- ms`;
    }
    applyTileHintWithAge('kpiDNSHint', 'kpiDnsAge', 'ribbonDnsCell', 'Porównaj resolvery', data.last_dns_at);

    // MOS VoIP & Gaming Score (ITU-T G.107 with BurstR)
    if (data.mos_score !== undefined) {
      const mosEl = document.getElementById('kpiMos');
      if (mosEl) mosEl.innerText = `${data.mos_score.toFixed(1)} / 4.5`;
      const rawQual = (data.mos_quality || 'Obliczanie...').replace(/\s*\([^)]*\)/g, '').trim();
      const burstNote = (data.burst_ratio && data.burst_ratio > 1.05) ? ` • BurstR: ${data.burst_ratio.toFixed(1)}x` : '';
      applyTileHintWithAge('kpiMosQuality', 'kpiMosAge', 'ribbonMosCell', `Klasa: ${rawQual}${burstNote}`, data.last_ping_at);
    }

    // Latest Bufferbloat Sample in KPI Ribbon
    if (data.latest_bufferbloat) {
      const bb = data.latest_bufferbloat;
      const gradeEl = document.getElementById('kpiBufferbloatGrade');
      const deltaEl = document.getElementById('kpiBufferbloatDelta');
      if (gradeEl) {
        gradeEl.innerText = bb.grade;
        gradeEl.className = `grade-badge-sm grade-${bb.grade.toLowerCase().replace('+', '-plus')}`;
      }
      if (deltaEl) {
        deltaEl.innerText = `+${bb.download_delta.toFixed(1)} ms`;
      }
      applyTileHintWithAge('kpiBufferbloatHint', 'kpiBufferbloatAge', 'ribbonBufferbloatCell', 'Latency under load', bb.timestamp);
    } else {
      applyTileHintWithAge('kpiBufferbloatHint', 'kpiBufferbloatAge', 'ribbonBufferbloatCell', 'Latency under load', null);
    }

    // Modal loss metrics sync
    document.getElementById('modalAvgLoss').innerText = `${data.avg_packet_loss.toFixed(2)}%`;
    document.getElementById('modalLossDowntime').innerText = `${data.total_outage_seconds}s (${formatDuration(data.total_outage_seconds)})`;
    document.getElementById('modalLossIncidents').innerText = `${data.outage_incidents} zdarzeń`;
    document.getElementById('modalLossUptime').innerText = `${data.uptime_percent.toFixed(2)}%`;

    const nomDown = (cachedSettings && cachedSettings.nominal_download_mbps) || 300;
    const nomUp = (cachedSettings && cachedSettings.nominal_upload_mbps) || 50;
    if (data.latest_speedtest) {
      const st = data.latest_speedtest;
      document.getElementById('kpiSpeed').innerText = `↓${st.download_mbps.toFixed(0)} / ↑${st.upload_mbps.toFixed(0)} Mbps`;
      applyTileHintWithAge('kpiSpeedDetail', 'kpiSpeedAge', 'ribbonSpeedCell', `Baza: ${nomDown} / ${nomUp} Mbps`, st.timestamp);
      const provUpper = (st.provider || 'ookla').toUpperCase();
      const badge = document.getElementById('speedEngineActiveBadge');
      if (badge) badge.innerText = `OSTATNI POMIAR: ${provUpper} (↓${st.download_mbps.toFixed(1)} / ↑${st.upload_mbps.toFixed(1)} Mbps)`;
    } else {
      document.getElementById('kpiSpeed').innerText = `↓-- / ↑--`;
      applyTileHintWithAge('kpiSpeedDetail', 'kpiSpeedAge', 'ribbonSpeedCell', `Baza: ${nomDown} / ${nomUp} Mbps`, null);
    }

    updateRibbonHealth();
  } catch (err) {
    console.error('Fetch summary error:', err);
  }
}

// 2b. Dynamic Ribbon Health Status Coloring (Good = Green, Warn = Yellow, Bad = Red)
function updateRibbonHealth() {
  if (!cachedSummary) return;
  const data = cachedSummary;

  // 1. ŚR. OPÓŹNIENIE (Ping / RTT)
  // Dobry: <= 25 ms, Ostrzeżenie: 25 - 60 ms, Zły/Krytyczny: > 60 ms
  if (data.total_samples > 0 || data.avg_ping_ms > 0) {
    if (data.avg_ping_ms <= 25.0) {
      setRibbonStatus('ribbonPingCell', 'good');
    } else if (data.avg_ping_ms <= 60.0) {
      setRibbonStatus('ribbonPingCell', 'warn');
    } else {
      setRibbonStatus('ribbonPingCell', 'bad');
    }
  }

  // 2. JITTER (ZMIENNOŚĆ OPÓŹNIEŃ)
  // Dobry: <= 3.0 ms, Ostrzeżenie: 3.0 - 8.0 ms, Zły/Krytyczny: > 8.0 ms
  if (data.total_samples > 0 || data.avg_jitter_ms > 0) {
    if (data.avg_jitter_ms <= 3.0) {
      setRibbonStatus('ribbonJitterCell', 'good');
    } else if (data.avg_jitter_ms <= 8.0) {
      setRibbonStatus('ribbonJitterCell', 'warn');
    } else {
      setRibbonStatus('ribbonJitterCell', 'bad');
    }
  }

  // 3. UTRATA PAKIETÓW (PACKET LOSS & UPTIME)
  // Dobry: loss < 0.5% oraz uptime >= 99.5%
  // Ostrzeżenie: loss <= 2.0% oraz uptime >= 98.0%
  // Zły: loss > 2.0% lub uptime < 98.0%
  if (data.total_samples > 0) {
    if (data.avg_packet_loss < 0.5 && data.uptime_percent >= 99.5) {
      setRibbonStatus('ribbonLossCell', 'good');
    } else if (data.avg_packet_loss <= 2.0 && data.uptime_percent >= 98.0) {
      setRibbonStatus('ribbonLossCell', 'warn');
    } else {
      setRibbonStatus('ribbonLossCell', 'bad');
    }
  }

  // 4. PRZEPUSTOWOŚĆ ŁĄCZA
  // Wydajność względem prędkości bazowej: Dobry >= 85%, Ostrzeżenie 70% - 84.9%, Zły < 70%
  if (data.latest_speedtest && cachedSettings) {
    const nomDown = cachedSettings.nominal_download_mbps || 300;
    const pct = (data.latest_speedtest.download_mbps / nomDown) * 100.0;
    if (pct >= 85.0) {
      setRibbonStatus('ribbonSpeedCell', 'good');
    } else if (pct >= 70.0) {
      setRibbonStatus('ribbonSpeedCell', 'warn');
    } else {
      setRibbonStatus('ribbonSpeedCell', 'bad');
    }
  }

  // 5. RESOLV DNS (CZAS ODPOWIEDZI RESOLVERA)
  // Dobry: <= 25 ms, Ostrzeżenie: 25 - 60 ms, Zły: > 60 ms
  if (data.avg_dns_duration_ms > 0) {
    if (data.avg_dns_duration_ms <= 25.0) {
      setRibbonStatus('ribbonDnsCell', 'good');
    } else if (data.avg_dns_duration_ms <= 60.0) {
      setRibbonStatus('ribbonDnsCell', 'warn');
    } else {
      setRibbonStatus('ribbonDnsCell', 'bad');
    }
  } else {
    setRibbonStatus('ribbonDnsCell', '');
  }

  // 6. JAKOŚĆ MOS (VOIP/GRY wg ITU-T G.107, skala 1.0 - 4.5)
  // Dobry: >= 4.2 (Krystaliczna/Idealna), Ostrzeżenie: 3.8 - 4.19 (Dobra/Średnia), Zły: < 3.8 (Pogorszona/Zrywanie)
  if (data.mos_score !== undefined && data.mos_score > 0) {
    if (data.mos_score >= 4.2) {
      setRibbonStatus('ribbonMosCell', 'good');
    } else if (data.mos_score >= 3.8) {
      setRibbonStatus('ribbonMosCell', 'warn');
    } else {
      setRibbonStatus('ribbonMosCell', 'bad');
    }
  }

  // 7. BUFFERBLOAT GRADE (OPÓŹNIENIE POD OBCIĄŻENIEM)
  // Dobry: A+, A, B, Ostrzeżenie: C, Zły: D, F
  if (data.latest_bufferbloat && data.latest_bufferbloat.grade) {
    const g = data.latest_bufferbloat.grade.toUpperCase();
    if (g.startsWith('A') || g.startsWith('B')) {
      setRibbonStatus('ribbonBufferbloatCell', 'good');
    } else if (g.startsWith('C')) {
      setRibbonStatus('ribbonBufferbloatCell', 'warn');
    } else {
      setRibbonStatus('ribbonBufferbloatCell', 'bad');
    }
  }
}

function setRibbonStatus(elementId, status) {
  const el = document.getElementById(elementId);
  if (!el) return;
  el.classList.remove('kpi-good', 'kpi-warn', 'kpi-bad');
  if (status === 'good') el.classList.add('kpi-good');
  else if (status === 'warn') el.classList.add('kpi-warn');
  else if (status === 'bad') el.classList.add('kpi-bad');
}

// 3. Telemetry Series
async function fetchSeries() {
  try {
    const res = await fetch(`/api/series?range=${currentRange}`);
    cachedSeriesPoints = await res.json();
    const points = cachedSeriesPoints;

    if (!points || points.length === 0) {
      pingChart.data.labels = [];
      pingChart.data.datasets.forEach(d => d.data = []);
      pingChart.update();
      lossChart.data.labels = [];
      lossChart.data.datasets[0].data = [];
      lossChart.update();
      const lossSubEl = document.getElementById('lossChartSubtitle');
      if (lossSubEl) lossSubEl.innerText = 'Próbki ICMP (3 pakiety/cel) // Brak zarejestrowanych próbek';
      return;
    }

    const timeMap = new Map();
    let latestRouter = '--';
    let latestNearest = '--';
    let latestWan = '--';

    points.forEach(p => {
      const t = formatTime(p.time);
      if (!timeMap.has(t)) {
        timeMap.set(t, { router: null, nearest: null, dns: null, custom: null, loss: 0 });
      }
      const entry = timeMap.get(t);
      if (p.target_type === 'router') {
        entry.router = p.avg_rtt;
        latestRouter = `${p.avg_rtt.toFixed(1)} ms`;
      } else if (p.target_type === 'nearest') {
        entry.nearest = p.avg_rtt;
        latestNearest = `${p.avg_rtt.toFixed(1)} ms`;
      } else if (p.target_type === 'custom') {
        entry.custom = p.avg_rtt;
      } else if (p.target === '8.8.8.8') {
        entry.dns = p.avg_rtt;
        latestWan = `${p.avg_rtt.toFixed(1)} ms`;
      } else if (p.target_type === 'dns' && entry.dns === null) {
        entry.dns = p.avg_rtt;
        latestWan = `${p.avg_rtt.toFixed(1)} ms`;
      }

      // Record highest packet loss observed across any tested node in this cycle
      if (p.packet_loss !== undefined && p.packet_loss > entry.loss) {
        entry.loss = p.packet_loss;
      }
    });

    document.getElementById('topoRouterPing').innerText = latestRouter;
    document.getElementById('topoNearestPing').innerText = latestNearest;
    document.getElementById('topoWanPing').innerText = latestWan;

    const labels = Array.from(timeMap.keys());
    const routerData = [];
    const nearestData = [];
    const dnsData = [];
    const customData = [];
    const lossData = [];

    labels.forEach(t => {
      const e = timeMap.get(t);
      routerData.push(e.router);
      nearestData.push(e.nearest);
      dnsData.push(e.dns);
      customData.push(e.custom);
      lossData.push(e.loss);
    });

    let maxLoss = 0;
    lossData.forEach(v => {
      if (v > maxLoss) maxLoss = v;
    });

    const lossSubEl = document.getElementById('lossChartSubtitle');
    if (lossSubEl) {
      if (labels.length > 0 && maxLoss === 0) {
        lossSubEl.innerHTML = '<span style="color: #10b981; font-weight: 600;">🟢 100% dostarczonych pakietów (0.00% strat na wszystkich węzłach)</span>';
      } else if (maxLoss > 0) {
        lossSubEl.innerHTML = `<span style="color: #ef4444; font-weight: 600;">⚠️ Wykryto utratę pakietów (maks: ${maxLoss.toFixed(1)}%)</span> // Próbki ICMP (3 pakiety/cel)`;
      } else {
        lossSubEl.innerText = 'Próbki ICMP (3 pakiety/cel) // 100% = brak odpowiedzi (Timeout)';
      }
    }

    lossChart.data.labels = labels;
    lossChart.data.datasets[0].data = lossData;
    lossChart.update();

    renderPingChart();
  } catch (err) {
    console.error('Fetch series error:', err);
  }
}

function buildMultiPingSeries(points, pointRadiusOverride) {
  const timeMap = new Map();
  points.forEach(p => {
    const key = String(p.time || '');
    if (!timeMap.has(key)) {
      timeMap.set(key, { rawTime: p.time, router: null, nearest: null, google: null, cf: null, quad9: null, custom: null });
    }
    const entry = timeMap.get(key);
    if (p.target_type === 'router') entry.router = p.avg_rtt;
    else if (p.target_type === 'nearest') entry.nearest = p.avg_rtt;
    else if (p.target_type === 'custom') entry.custom = p.avg_rtt;
    else if (p.target === '8.8.8.8') entry.google = p.avg_rtt;
    else if (p.target === '1.1.1.1') entry.cf = p.avg_rtt;
    else if (p.target === '9.9.9.9') entry.quad9 = p.avg_rtt;
    else if (p.target_type === 'dns' && entry.google === null) entry.google = p.avg_rtt;
  });

  const keys = Array.from(timeMap.keys());
  const labels = keys.map(k => formatTime(timeMap.get(k).rawTime));
  const routerData = [];
  const nearestData = [];
  const googleData = [];
  const cfData = [];
  const quad9Data = [];
  const customData = [];

  keys.forEach(k => {
    const e = timeMap.get(k);
    routerData.push(e.router);
    nearestData.push(e.nearest);
    googleData.push(e.google);
    cfData.push(e.cf);
    quad9Data.push(e.quad9);
    customData.push(e.custom);
  });

  const r = pointRadiusOverride !== undefined ? pointRadiusOverride : (labels.length <= 5 ? 3 : 0);
  const datasets = [
    { label: 'Router domowy', data: routerData, borderColor: '#10b981', backgroundColor: 'rgba(16, 185, 129, 0.05)', tension: 0.15, pointRadius: r, pointHitRadius: 10, borderWidth: 2, spanGaps: false, fill: false },
    { label: 'Najbliższy węzeł', data: nearestData, borderColor: '#38bdf8', backgroundColor: 'rgba(56, 189, 248, 0.05)', tension: 0.15, pointRadius: r, pointHitRadius: 10, borderWidth: 2, spanGaps: false, fill: false },
    { label: 'Google (8.8.8.8)', data: googleData, borderColor: '#a855f7', backgroundColor: 'rgba(168, 85, 247, 0.05)', tension: 0.15, pointRadius: r, pointHitRadius: 10, borderWidth: 2, spanGaps: false, fill: false },
    { label: 'Cloudflare (1.1.1.1)', data: cfData, borderColor: '#ec4899', backgroundColor: 'rgba(236, 72, 153, 0.05)', tension: 0.15, pointRadius: r, pointHitRadius: 10, borderWidth: 2, spanGaps: false, fill: false },
    { label: 'Quad9 (9.9.9.9)', data: quad9Data, borderColor: '#2dd4bf', backgroundColor: 'rgba(45, 212, 191, 0.05)', tension: 0.15, pointRadius: r, pointHitRadius: 10, borderWidth: 2, spanGaps: false, fill: false },
    { label: 'Własne cele', data: customData, borderColor: '#f59e0b', backgroundColor: 'rgba(245, 158, 11, 0.05)', tension: 0.15, pointRadius: r, pointHitRadius: 10, borderWidth: 1.5, borderDash: [3, 3], spanGaps: false, fill: false }
  ];
  return { labels, datasets };
}

function renderPingChart() {
  if (!pingChart || !cachedSeriesPoints || cachedSeriesPoints.length === 0) return;
  const built = buildMultiPingSeries(cachedSeriesPoints);
  pingChart.data.labels = built.labels;
  pingChart.data.datasets = built.datasets;
  pingChart.update();
}

// 4. Speedtests history
async function fetchSpeedtests() {
  try {
    const res = await fetch(`/api/speedtests?range=${currentRange}`);
    const tests = await res.json();
    cachedSpeedtests = tests || [];

    if (!tests || tests.length === 0) {
      speedChart.data.labels = [];
      speedChart.data.datasets[0].data = [];
      speedChart.data.datasets[1].data = [];
      speedChart.update();
      renderSpeedtestEngineComparison([]);
      const badge = document.getElementById('speedEngineActiveBadge');
      if (badge && !isSpeedtestRunning) {
        badge.innerText = 'OCZEKIWANIE NA POMIAR // KLIKNIJ TEST PRĘDKOŚCI LUB POCZEKAJ NA CYKL';
      }
      return;
    }

    const labels = tests.map(t => {
      const p = (t.provider || 'ookla').substring(0, 2).toUpperCase();
      return `${formatTime(t.timestamp)} [${p}]`;
    });
    const dl = tests.map(t => t.download_mbps);
    const ul = tests.map(t => t.upload_mbps);

    speedChart.data.labels = labels;
    speedChart.data.datasets[0].data = dl;
    speedChart.data.datasets[1].data = ul;
    speedChart.update();

    renderSpeedtestEngineComparison(cachedSpeedtests);
  } catch (err) {
    console.error('Fetch speedtests error:', err);
  }
}

function renderSpeedtestEngineComparison(tests) {
  if (!tests) tests = [];

  let latestOokla = null;
  let latestCf = null;
  let latestFast = null;

  for (let i = tests.length - 1; i >= 0; i--) {
    const t = tests[i];
    const prov = (t.provider || 'ookla').toLowerCase();
    if (!latestOokla && prov === 'ookla') latestOokla = t;
    if (!latestCf && prov === 'cloudflare') latestCf = t;
    if (!latestFast && (prov === 'fast' || prov === 'netflix' || prov === 'fastcom')) latestFast = t;
  }

  // Update Ookla Card
  const ooklaTimeEl = document.getElementById('ooklaTime');
  if (ooklaTimeEl) {
    if (latestOokla) {
      ooklaTimeEl.innerText = formatTime(latestOokla.timestamp);
      document.getElementById('ooklaDl').innerText = `${latestOokla.download_mbps.toFixed(1)} Mbps`;
      document.getElementById('ooklaUl').innerText = `${latestOokla.upload_mbps.toFixed(1)} Mbps`;
      document.getElementById('ooklaPing').innerText = `${latestOokla.latency_ms.toFixed(1)} ms`;
      document.getElementById('ooklaServer').innerText = latestOokla.server_sponsor || latestOokla.server_name || 'Serwer Ookla';
    } else {
      ooklaTimeEl.innerText = 'brak danych';
      document.getElementById('ooklaDl').innerText = '-- Mbps';
      document.getElementById('ooklaUl').innerText = '-- Mbps';
      document.getElementById('ooklaPing').innerText = '-- ms';
      document.getElementById('ooklaServer').innerText = 'Wybierz Ookla';
    }
  }

  // Update Cloudflare Card
  const cfTimeEl = document.getElementById('cfTime');
  if (cfTimeEl) {
    if (latestCf) {
      cfTimeEl.innerText = formatTime(latestCf.timestamp);
      document.getElementById('cfDl').innerText = `${latestCf.download_mbps.toFixed(1)} Mbps`;
      document.getElementById('cfUl').innerText = `${latestCf.upload_mbps.toFixed(1)} Mbps`;
      document.getElementById('cfPing').innerText = `${latestCf.latency_ms.toFixed(1)} ms`;
      document.getElementById('cfServer').innerText = latestCf.server_name || 'Anycast CDN';
    } else {
      cfTimeEl.innerText = 'brak danych';
      document.getElementById('cfDl').innerText = '-- Mbps';
      document.getElementById('cfUl').innerText = '-- Mbps';
      document.getElementById('cfPing').innerText = '-- ms';
      document.getElementById('cfServer').innerText = 'Wybierz Cloudflare';
    }
  }

  // Update Fast.com Card
  const fastTimeEl = document.getElementById('fastTime');
  if (fastTimeEl) {
    if (latestFast) {
      fastTimeEl.innerText = formatTime(latestFast.timestamp);
      document.getElementById('fastDl').innerText = `${latestFast.download_mbps.toFixed(1)} Mbps`;
      document.getElementById('fastUl').innerText = `${latestFast.upload_mbps.toFixed(1)} Mbps`;
      document.getElementById('fastPing').innerText = `${latestFast.latency_ms.toFixed(1)} ms`;
      document.getElementById('fastServer').innerText = latestFast.server_name || 'Open Connect CDN';
    } else {
      fastTimeEl.innerText = 'brak danych';
      document.getElementById('fastDl').innerText = '-- Mbps';
      document.getElementById('fastUl').innerText = '-- Mbps';
      document.getElementById('fastPing').innerText = '-- ms';
      document.getElementById('fastServer').innerText = 'Wybierz Fast.com';
    }
  }

  // Update Traffic Guard Badges on engine cards
  const updateTgBadge = (elId, sample) => {
    const el = document.getElementById(elId);
    if (!el) return;
    if (!sample) {
      el.className = 'tg-badge tg-clear';
      el.innerText = '🛡️ CISZA';
      return;
    }
    const st = sample.traffic_guard_status || 'CLEAR';
    const mbps = sample.background_traffic_mbps || 0;
    if (st === 'BUSY') {
      el.className = 'tg-badge tg-busy';
      el.innerText = `⚠️ RUCH ${mbps.toFixed(1)}M`;
      el.title = `Wykryto aktywność w tle (${mbps.toFixed(2)} Mbps) - łącze obciążone przed testem`;
    } else if (st === 'DISABLED') {
      el.className = 'tg-badge tg-disabled';
      el.innerText = '⚪ WYŁĄCZONY';
      el.title = 'Strażnik tła sieciowego był wyłączony';
    } else {
      el.className = 'tg-badge tg-clear';
      el.innerText = `🛡️ CISZA ${mbps > 0 ? `(${mbps.toFixed(1)}M)` : ''}`;
      el.title = `Cisza w sieci lokalnej potwierdzona (${mbps.toFixed(2)} Mbps)`;
    }
  };

  updateTgBadge('ooklaTGBadge', latestOokla);
  updateTgBadge('cfTGBadge', latestCf);
  updateTgBadge('fastTGBadge', latestFast);

  // Update top modal traffic guard pill based on the newest available test
  const newestTest = tests.length > 0 ? tests[tests.length - 1] : null;
  const modalTgPill = document.getElementById('modalTrafficGuardPill');
  if (modalTgPill) {
    if (newestTest) {
      const st = newestTest.traffic_guard_status || 'CLEAR';
      const mbps = newestTest.background_traffic_mbps || 0;
      if (st === 'BUSY') {
        modalTgPill.className = 'tg-badge tg-busy';
        modalTgPill.innerText = `⚠️ RUCH W TLE: ${mbps.toFixed(2)} Mbps (ŁĄCZE OBCIĄŻONE)`;
      } else if (st === 'DISABLED') {
        modalTgPill.className = 'tg-badge tg-disabled';
        modalTgPill.innerText = '⚪ STRAŻNIK CISZY: WYŁĄCZONY';
      } else {
        modalTgPill.className = 'tg-badge tg-clear';
        modalTgPill.innerText = `🛡️ CISZA SIECIOWA: ${mbps.toFixed(2)} Mbps (OK)`;
      }
    } else {
      modalTgPill.className = 'tg-badge tg-clear';
      modalTgPill.innerText = '🛡️ STRAŻNIK CISZY: AKTYWNY';
    }
  }

  // Peering Insight Analysis
  const insightBox = document.getElementById('peeringInsightBox');
  const insightText = document.getElementById('peeringInsightText');
  if (insightText && insightBox) {
    if (latestOokla && (latestFast || latestCf)) {
      let notices = [];
      if (latestFast && latestFast.download_mbps < latestOokla.download_mbps * 0.6) {
        const dropPct = (((latestOokla.download_mbps - latestFast.download_mbps) / latestOokla.download_mbps) * 100).toFixed(0);
        notices.push(`⚠️ <strong>Podejrzenie throttlingu strumieniowania:</strong> Netflix Fast.com (${latestFast.download_mbps.toFixed(1)} Mbps) osiąga o ${dropPct}% niższą prędkość niż Ookla (${latestOokla.download_mbps.toFixed(1)} Mbps). Może to wskazywać na sztuczne ograniczanie pasma wideo lub zapchany punkt wymiany ruchu (IXP) Twojego operatora.`);
      }
      if (latestCf && latestCf.download_mbps < latestOokla.download_mbps * 0.6) {
        const dropPct = (((latestOokla.download_mbps - latestCf.download_mbps) / latestOokla.download_mbps) * 100).toFixed(0);
        notices.push(`⚠️ <strong>Wąskie gardło na węźle Anycast:</strong> Cloudflare Edge (${latestCf.download_mbps.toFixed(1)} Mbps) wykazuje transfer o ${dropPct}% niższy niż oficjalny Speedtest. Oznacza to gorszą wydajność na globalnych stronach WWW i chmurze.`);
      }
      if (notices.length > 0) {
        insightText.innerHTML = notices.join('<br>');
        insightBox.style.background = 'rgba(245, 158, 11, 0.12)';
        insightBox.style.borderColor = 'rgba(245, 158, 11, 0.35)';
      } else {
        insightText.innerHTML = `✅ <strong>Spójny peering i brak throttlingu:</strong> Wyniki pomiędzy serwerami pomiarowymi Ookla a sieciami CDN (Cloudflare Edge i Netflix Open Connect) są zbliżone. Operator ISP nie faworyzuje ruchu testowego kosztem rzeczywistych usług.`;
        insightBox.style.background = 'rgba(16, 185, 129, 0.12)';
        insightBox.style.borderColor = 'rgba(16, 185, 129, 0.35)';
      }
    } else {
      insightText.innerHTML = 'ℹ️ Wykonaj testy na wszystkich 3 silnikach (lub użyj <strong>⚡ PORÓWNAJ WSZYSTKIE 3</strong>), aby aktywować automatyczną detekcję throttlingu ISP i analizę punktów styku sieci.';
      insightBox.style.background = 'rgba(30, 41, 59, 0.5)';
      insightBox.style.borderColor = 'rgba(255, 255, 255, 0.07)';
    }
  }
}

// 5. MTR Route Diagnostics Matrix
async function fetchMTR() {
  try {
    const res = await fetch('/api/mtr?limit=10');
    const runs = await res.json();
    const container = document.getElementById('mtrRunsList');
    const modalTbody = document.getElementById('modalMtrTableBody');
    const summarySpan = document.getElementById('mtrSummaryText');

    if (!runs || runs.length === 0) {
      if (container) container.innerHTML = '<div class="matrix-empty">Brak danych MTR. Użyj przycisku „TRASA MTR”.</div>';
      if (modalTbody) modalTbody.innerHTML = '<tr><td colspan="8" class="matrix-empty">Brak danych MTR. Wpisz cel powyżej i uruchom MTR.</td></tr>';
      return;
    }

    if (summarySpan) {
      summarySpan.innerText = `Zarejestrowano ${runs.length} analiz tras // Kliknij wiersz, aby rozwinąć`;
    }

    if (container) {
      container.innerHTML = runs.map((run, idx) => {
        const timeStr = new Date(run.timestamp).toLocaleTimeString('pl-PL');
        const dateStr = new Date(run.timestamp).toLocaleDateString('pl-PL', { day: '2-digit', month: '2-digit' });
        const hopsCount = run.hops ? run.hops.length : 0;

        let maxLoss = 0;
        let worstHopNum = 0;
        let avgFinalRtt = 0;

        if (run.hops && run.hops.length > 0) {
          const finalHop = run.hops[run.hops.length - 1];
          avgFinalRtt = finalHop.avg_rtt;

          run.hops.forEach(h => {
            if (h.loss_percent > maxLoss) {
              maxLoss = h.loss_percent;
              worstHopNum = h.hop_num;
            }
          });
        }

        let statusBadge = '';
        if (maxLoss >= 15) {
          statusBadge = `<span class="mtr-sum-status badge-loss-bad">⚠️ STRATA ${maxLoss.toFixed(0)}% (Hop #${worstHopNum})</span>`;
        } else if (maxLoss > 0) {
          statusBadge = `<span class="mtr-sum-status" style="background:rgba(245,158,11,0.15);color:#f59e0b;border:1px solid rgba(245,158,11,0.3);">⚡ STRATA ${maxLoss.toFixed(1)}%</span>`;
        } else {
          statusBadge = `<span class="mtr-sum-status badge-loss-ok">✅ 0% STRAT (Śr. ${avgFinalRtt > 0 ? avgFinalRtt.toFixed(1) + ' ms' : '--'})</span>`;
        }

        const hopsHtml = (run.hops && run.hops.length > 0) 
          ? run.hops.map(h => {
              const lossClass = h.loss_percent > 10 ? 'badge-loss-bad' : 'badge-loss-ok';
              let diag = 'Węzeł pośredni';
              if (h.hop_num === 1) diag = '🏠 Router domowy (LAN)';
              else if (h.hop_num <= 3) diag = '🏢 Brama dostępowa ISP';
              else if (h.hop_num === run.hops.length) diag = '🎯 Cel docelowy';
              if (h.as_org) {
                diag += ` <span style="color:#64748b;">(${h.as_org})</span>`;
              }
              const asnPill = h.asn
                ? `<span style="margin-left:0.4rem; padding:1px 5px; border-radius:3px; font-size:0.68rem; background:rgba(56,189,248,0.12); color:#38bdf8; border:1px solid rgba(56,189,248,0.25);">${h.asn}</span>`
                : '';

              return `
                <tr>
                  <td><strong style="color: #38bdf8;">#${String(h.hop_num).padStart(2, '0')}</strong></td>
                  <td style="color: #f1f5f9; font-weight: 500;">${h.host || h.ip || '*'}${asnPill}</td>
                  <td class="${lossClass}">${h.loss_percent.toFixed(1)}%</td>
                  <td style="color: #808a9d;">${h.sent || 3}</td>
                  <td style="color: #10b981; font-weight: 700;">${h.avg_rtt > 0 ? h.avg_rtt.toFixed(1) + ' ms' : '*'}</td>
                  <td style="color: #808a9d;">${h.best_rtt > 0 ? h.best_rtt.toFixed(1) + ' ms' : '*'}</td>
                  <td style="color: #808a9d;">${h.worst_rtt > 0 ? h.worst_rtt.toFixed(1) + ' ms' : '*'}</td>
                  <td style="color: #94a3b8; font-size: 0.72rem;">${diag}</td>
                </tr>
              `;
            }).join('')
          : '<tr><td colspan="8" class="matrix-empty">Brak szczegółów przeskoków.</td></tr>';

        const rerouteBadge = run.reroute_detected
          ? `<span class="mtr-sum-status" style="background:rgba(245,158,11,0.2);color:#fbbf24;border:1px solid rgba(245,158,11,0.4);">🔀 REROUTE</span>`
          : '';
        const asPathBar = run.as_path
          ? `<div class="mono" style="font-size:0.7rem; color:#94a3b8; padding:0.35rem 0.65rem; margin-bottom:0.4rem; background:rgba(15,23,42,0.5); border-radius:4px;">🌐 Ścieżka AS: <strong style="color:#38bdf8;">${run.as_path}</strong></div>`
          : '';

        // Use user's expanded state - DO NOT auto-expand on periodic refreshes
        const isExpanded = expandedMtrRuns.has(run.id);
        const isOpen = isExpanded ? 'open' : '';
        const isHidden = isExpanded ? '' : 'hidden';

        return `
          <div class="mtr-accordion-card ${isOpen}" id="mtrCard_${run.id}">
            <div class="mtr-row-summary" onclick="toggleMtrCard(${run.id})">
              <div class="mtr-sum-left">
                <span class="mtr-toggle-arrow">▸</span>
                <span class="mtr-sum-time mono">${dateStr} ${timeStr}</span>
                <span class="mtr-sum-target mono">CEL: ${run.target}</span>
                <span class="mtr-sum-trigger">${run.trigger_reason || 'Pomiar trasy'}</span>
              </div>
              <div class="mtr-sum-right">
                <span class="mtr-sum-hops mono">${hopsCount} przeskoków</span>
                ${rerouteBadge}
                ${statusBadge}
              </div>
            </div>
            <div class="mtr-row-details ${isHidden}" id="mtrDetails_${run.id}">
              ${asPathBar}
              <div class="matrix-table-wrap">
                <table class="matrix-table">
                  <thead>
                    <tr>
                      <th style="width: 50px;">HOP</th>
                      <th>HOST / BRAMA SIECIOWA</th>
                      <th style="width: 85px;">STRATA %</th>
                      <th style="width: 60px;">SNT</th>
                      <th style="width: 85px;">ŚR. PING</th>
                      <th style="width: 75px;">MIN</th>
                      <th style="width: 75px;">MAX</th>
                      <th>DIAGNOZA WĘZŁA</th>
                    </tr>
                  </thead>
                  <tbody>
                    ${hopsHtml}
                  </tbody>
                </table>
              </div>
            </div>
          </div>
        `;
      }).join('');
    }

    if (modalTbody && runs.length > 0 && runs[0].hops) {
      modalTbody.innerHTML = runs[0].hops.map(h => {
        const lossClass = h.loss_percent > 10 ? 'badge-loss-bad' : 'badge-loss-ok';
        let diag = '<span style="color:#10b981;">Stabilny</span>';
        if (h.loss_percent > 10) diag = '<span style="color:#ef4444;font-weight:700;">Gubienie pakietów</span>';
        else if (h.avg_rtt > 50) diag = '<span style="color:#f59e0b;">Zwiększone opóźnienie</span>';

        return `
          <tr>
            <td><strong style="color: #38bdf8;">#${String(h.hop_num).padStart(2, '0')}</strong></td>
            <td style="color: #f1f5f9; font-weight: 600;">${h.host || h.ip || '*'}</td>
            <td class="${lossClass}">${h.loss_percent.toFixed(1)}%</td>
            <td style="color: #808a9d;">${h.sent || 3}</td>
            <td style="color: #10b981; font-weight: 700;">${h.avg_rtt > 0 ? h.avg_rtt.toFixed(1) + ' ms' : '*'}</td>
            <td style="color: #808a9d;">${h.best_rtt > 0 ? h.best_rtt.toFixed(1) + ' ms' : '*'}</td>
            <td style="color: #808a9d;">${h.worst_rtt > 0 ? h.worst_rtt.toFixed(1) + ' ms' : '*'}</td>
            <td>${diag}</td>
          </tr>
        `;
      }).join('');
    }
  } catch (err) {
    console.error('Fetch MTR error:', err);
  }
}

function toggleMtrCard(id) {
  if (expandedMtrRuns.has(id)) {
    expandedMtrRuns.delete(id);
  } else {
    expandedMtrRuns.add(id);
  }
  const card = document.getElementById(`mtrCard_${id}`);
  const details = document.getElementById(`mtrDetails_${id}`);
  if (!card || !details) return;
  card.classList.toggle('open');
  details.classList.toggle('hidden');
}

// 6. Target Switchboard with Checkbox Toggles
async function fetchTargets() {
  try {
    const res = await fetch('/api/targets');
    const targets = await res.json();
    window.cachedTargetsList = targets || [];
    updateMtrTargetSelect();
    const container = document.getElementById('targetsList');
    const countEl = document.getElementById('targetsCount');

    if (!targets || targets.length === 0) {
      container.innerHTML = '<div class="matrix-empty">Brak celów</div>';
      countEl.innerText = '0';
      return;
    }

    countEl.innerText = String(targets.length);

    container.innerHTML = targets.map(t => {
      const isChecked = t.enabled ? 'checked' : '';
      const badge = t.builtin 
        ? '<span class="switch-tag-builtin">ZALECANY</span>' 
        : `<button class="btn-remove-target" onclick="deleteTarget(${t.id})" title="Usuń ten cel">✕</button>`;

      return `
        <div class="switch-item">
          <div style="display: flex; align-items: center; min-width: 0; flex: 1;">
            <input type="checkbox" class="target-check-toggle" ${isChecked} onchange="toggleTarget(${t.id || 0}, '${t.host}', ${t.builtin}, this.checked)" title="Włącz lub wyłącz ten cel z próbkowania">
            <div class="switch-left">
              <span class="switch-host">${t.host}</span>
              <span class="switch-label">${t.label || ''}</span>
            </div>
          </div>
          ${badge}
        </div>
      `;
    }).join('');
  } catch (err) {
    console.error('Fetch targets error:', err);
  }
}

function updateMtrTargetSelect() {
  const sel = document.getElementById('mtrTargetSelect');
  if (!sel) return;
  const currentVal = sel.value;

  const targets = new Set();
  let defTarget = '8.8.8.8';
  if (cachedSettings && cachedSettings.settings && cachedSettings.settings.mtr_default_target) {
    defTarget = cachedSettings.settings.mtr_default_target;
  }
  targets.add(defTarget);

  if (window.cachedTargetsList && Array.isArray(window.cachedTargetsList)) {
    window.cachedTargetsList.forEach(t => {
      if (t.host && t.host !== '127.0.0.1' && t.host !== 'localhost' && t.host !== '1.1.1.1') {
        targets.add(t.host);
      }
    });
  }

  targets.add('8.8.8.8');
  targets.add('9.9.9.9');
  targets.add('208.67.222.222');
  targets.add('94.140.14.14');
  targets.add('4.2.2.2');

  sel.innerHTML = Array.from(targets).map(t => {
    let lbl = t;
    if (t === defTarget) lbl = `${t} (Domyślny MTR)`;
    else if (t === '8.8.8.8') lbl = `${t} (Google)`;
    else if (t === '9.9.9.9') lbl = `${t} (Quad9)`;
    else if (t === '208.67.222.222') lbl = `${t} (Cisco OpenDNS)`;
    else if (t === '94.140.14.14') lbl = `${t} (AdGuard DNS)`;
    else if (t === '4.2.2.2') lbl = `${t} (Level3/Lumen Transit)`;
    return `<option value="${t}">${lbl}</option>`;
  }).join('');

  if (currentVal && targets.has(currentVal)) {
    sel.value = currentVal;
  } else {
    sel.value = defTarget;
  }
}

async function toggleTarget(id, host, builtin, enabled) {
  try {
    await fetch('/api/targets/toggle', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ id, host, builtin, enabled })
    });
  } catch (err) {
    console.error('Toggle target error:', err);
  }
}

function getOutageThresholdMin() {
  if (cachedSettings && cachedSettings.settings && cachedSettings.settings.outage_threshold_min) {
    const val = parseInt(cachedSettings.settings.outage_threshold_min, 10);
    if (!isNaN(val) && val > 0) return val;
  }
  return 1;
}

// 7. Incidents Ledger (High-Contrast Diagnostic View)
async function fetchIncidents() {
  try {
    const res = await fetch(`/api/incidents?limit=100&class=${currentIncidentClass}`);
    const incidents = await res.json();
    cachedIncidents = incidents || [];

    const threshMin = getOutageThresholdMin();
    const threshSec = threshMin * 60;

    let total = cachedIncidents.length;
    let persistentCount = 0;
    let transientCount = 0;
    let slaCount = 0;
    let totalDowntimeSec = 0;

    cachedIncidents.forEach(inc => {
      const isSla = inc.incident_type === 'SPEED_DEGRADATION';
      const isPersistent = !isSla && (inc.incident_class === 'PERSISTENT' || inc.duration_seconds >= threshSec);
      if (isSla) {
        slaCount++;
      } else if (isPersistent) {
        persistentCount++;
      } else {
        transientCount++;
      }
      totalDowntimeSec += (inc.duration_seconds || 0);
    });

    // 1. Header Button Badge
    const headerBadge = document.getElementById('eventsBadge');
    if (headerBadge) {
      headerBadge.innerText = String(total);
      if (total === 0) {
        headerBadge.classList.add('zero');
      } else {
        headerBadge.classList.remove('zero');
      }
    }

    // 2. Side Panel Quick Overview Card
    const sidePersistent = document.getElementById('sideEvtPersistent');
    if (sidePersistent) {
      sidePersistent.innerText = String(persistentCount);
      if (sidePersistent.parentElement) {
        sidePersistent.parentElement.title = `Awarie trwające powyżej ${threshMin} min`;
      }
    }
    const sideTransient = document.getElementById('sideEvtTransient');
    if (sideTransient) {
      sideTransient.innerText = String(transientCount);
      if (sideTransient.parentElement) {
        sideTransient.parentElement.title = `Chwilowe dropy poniżej ${threshMin} min`;
      }
    }
    const sideSla = document.getElementById('sideEvtSla');
    if (sideSla) sideSla.innerText = String(slaCount);
    const sideTotal = document.getElementById('sideEvtTotal');
    if (sideTotal) sideTotal.innerText = String(total);

    const sideRecentBox = document.getElementById('sideRecentIncidentBox');
    if (sideRecentBox) {
      const activeInc = cachedIncidents.find(i => i.is_active && i.incident_type !== 'SPEED_DEGRADATION');
      if (activeInc) {
        sideRecentBox.innerHTML = `<span style="color:#ef4444; font-weight:700;">🔴 TRWA: ${activeInc.incident_type}</span><div style="font-size:0.68rem; color:#fca5a5; margin-top:2px;">${formatRelativeTime(activeInc.start_time)} (${formatDuration(activeInc.duration_seconds)})</div>`;
      } else if (cachedIncidents.length > 0) {
        const last = cachedIncidents[0];
        const isSla = last.incident_type === 'SPEED_DEGRADATION';
        const isPers = !isSla && (last.incident_class === 'PERSISTENT' || last.duration_seconds >= threshSec);
        const color = isSla ? '#c084fc' : (isPers ? '#ef4444' : '#f59e0b');
        const durLabel = isSla ? 'Pomiar punktowy' : formatDuration(last.duration_seconds);
        sideRecentBox.innerHTML = `<span>Ostatnie: <strong style="color:${color};">${last.incident_type}</strong></span><div style="font-size:0.68rem; color:#94a3b8; margin-top:2px;">${formatRelativeTime(last.start_time)} (${durLabel})</div>`;
      } else {
        sideRecentBox.innerHTML = `<span style="color:#10b981;">✓ Brak zarejestrowanych zakłóceń</span>`;
      }
    }

    // 3. Modal Summary Statistics
    const mTotal = document.getElementById('evtTotalCount');
    if (mTotal) mTotal.innerText = String(total);
    const mPers = document.getElementById('evtPersistentCount');
    if (mPers) mPers.innerText = String(persistentCount);
    const mTrans = document.getElementById('evtTransientCount');
    if (mTrans) mTrans.innerText = String(transientCount);
    const mSla = document.getElementById('evtSlaCount');
    if (mSla) mSla.innerText = String(slaCount);
    const mDown = document.getElementById('evtTotalDowntime');
    if (mDown) mDown.innerText = formatDuration(totalDowntimeSec);

    // Update dynamic threshold labels in modal
    const evtPersLbl = document.getElementById('evtPersistentLabel');
    if (evtPersLbl) evtPersLbl.innerText = `🔴 TRWAŁE (>${threshMin} min)`;
    const evtTransLbl = document.getElementById('evtTransientLabel');
    if (evtTransLbl) evtTransLbl.innerText = `⚡ CHWILOWE (<${threshMin} min)`;

    const tabPers = document.getElementById('evtFilterPersistent');
    if (tabPers) {
      tabPers.innerText = `🔴 Trwałe (>${threshMin} min)`;
      tabPers.title = `Awarie trwające ponad ${threshMin} min`;
    }
    const tabTrans = document.getElementById('evtFilterTransient');
    if (tabTrans) tabTrans.innerText = `⚡ Chwilowe (<${threshMin} min)`;

    // 4. Render Table in Modal
    filterAndRenderEventsTable();

  } catch (err) {
    console.error('Fetch incidents error:', err);
  }
}

function filterAndRenderEventsTable() {
  const tbody = document.getElementById('eventsTableBody');
  if (!tbody) return;

  const threshMin = getOutageThresholdMin();
  const threshSec = threshMin * 60;

  let filtered = cachedIncidents;
  if (evtSearchQuery) {
    const q = evtSearchQuery.toLowerCase();
    filtered = filtered.filter(i => 
      (i.incident_type && i.incident_type.toLowerCase().includes(q)) ||
      (i.description && i.description.toLowerCase().includes(q)) ||
      (i.root_cause && i.root_cause.toLowerCase().includes(q)) ||
      (i.incident_class && i.incident_class.toLowerCase().includes(q))
    );
  }

  if (filtered.length === 0) {
    tbody.innerHTML = '<tr><td colspan="7" class="text-center text-muted" style="padding:2.5rem; font-size:0.85rem;">✓ Brak zarejestrowanych zdarzeń spełniających wybrane kryteria.</td></tr>';
    return;
  }

  tbody.innerHTML = filtered.map(inc => {
    const dt = new Date(inc.start_time);
    const dateStr = dt.toLocaleDateString('pl-PL', { day: '2-digit', month: '2-digit' });
    const timeStr = dt.toLocaleTimeString('pl-PL', { hour: '2-digit', minute: '2-digit', second: '2-digit' });
    const relTime = formatRelativeTime(inc.start_time);

    const isSla = inc.incident_type === 'SPEED_DEGRADATION';
    const isPersistent = !isSla && (inc.incident_class === 'PERSISTENT' || inc.duration_seconds >= threshSec);

    let classBadge = '';
    if (isSla) {
      classBadge = '<span class="inc-card-badge badge-sla">📉 SPADEK PRĘDKOŚCI</span>';
    } else if (isPersistent) {
      classBadge = `<span class="inc-card-badge badge-persistent">🔴 TRWAŁA (&gt;${threshMin}m)</span>`;
    } else {
      classBadge = '<span class="inc-card-badge badge-transient">⚡ CHWILOWA</span>';
    }

    let typeIcon = '⚠️';
    if (inc.incident_type === 'OUTAGE') typeIcon = '🚫';
    else if (inc.incident_type === 'PACKET_LOSS') typeIcon = '📉';
    else if (inc.incident_type === 'HIGH_LATENCY') typeIcon = '⏳';
    else if (inc.incident_type === 'SPEED_DEGRADATION') typeIcon = '⚡';

    let durationStr = '';
    let statusBadge = '';

    if (isSla) {
      durationStr = '<span class="mono" style="color:#c084fc; font-weight:600; white-space:nowrap;">Pomiar punktowy</span>';
      statusBadge = '<span class="badge-sla-evt">ODNOTOWANO</span>';
    } else if (inc.is_active) {
      durationStr = '<strong style="color:#ef4444; animation:pulse-alert 1.5s infinite; white-space:nowrap; display:inline-block;">TRWA TERAZ</strong>';
      statusBadge = '<span class="badge-active-evt">TRWA TERAZ</span>';
    } else {
      durationStr = `<span style="white-space:nowrap;">${formatDuration(inc.duration_seconds)}</span>`;
      statusBadge = '<span class="badge-resolved-evt">ROZWIĄZANA</span>';
    }

    let causeLabel = 'AWARIA ISP (WAN)';
    let causeStyle = 'background:rgba(239,68,68,0.12); color:#fca5a5; border:1px solid rgba(239,68,68,0.3);';
    if (inc.root_cause === 'LOCAL_ROUTER') {
      causeLabel = 'SIEĆ LOKALNA / ROUTER';
      causeStyle = 'background:rgba(6,182,212,0.12); color:#38bdf8; border:1px solid rgba(6,182,212,0.3);';
    } else if (inc.root_cause === 'DNS_SERVER') {
      causeLabel = 'RESOLVER DNS';
      causeStyle = 'background:rgba(168,85,247,0.12); color:#c084fc; border:1px solid rgba(168,85,247,0.3);';
    }

    const rowClass = (!isSla && inc.is_active) ? 'active-incident-row' : '';

    return `
      <tr class="${rowClass}">
        <td class="mono" style="white-space:nowrap;">
          <div style="font-weight:700; color:#f1f5f9;">${dateStr} ${timeStr}</div>
          <div style="font-size:0.68rem; color:#808a9d;">${relTime}</div>
        </td>
        <td style="white-space:nowrap;">
          <span style="font-weight:700; color:#ffffff; display:inline-flex; align-items:center; gap:0.35rem; white-space:nowrap;">
            <span>${typeIcon}</span> ${inc.incident_type}
          </span>
        </td>
        <td style="white-space:nowrap;">${classBadge}</td>
        <td class="mono" style="white-space:nowrap;">${durationStr}</td>
        <td style="white-space:nowrap;">
          <span class="inc-cause-badge" style="${causeStyle} white-space:nowrap !important;">
            ${causeLabel}
          </span>
        </td>
        <td style="color:#cbd5e1; font-size:0.75rem;">${inc.description}</td>
        <td style="text-align:center; white-space:nowrap;">${statusBadge}</td>
      </tr>
    `;
  }).join('');
}

// 8. Settings & Baseline Speed Fetch & Live Calculator
async function fetchSettings() {
  try {
    const res = await fetch('/api/settings');
    cachedSettings = await res.json();
    const s = cachedSettings.settings || {};
    updateMtrTargetSelect();

    const nomDown = cachedSettings.nominal_download_mbps || 300;
    const nomUp = cachedSettings.nominal_upload_mbps || 50;

    const latestSpeedTs = (cachedSummary && cachedSummary.latest_speedtest) ? cachedSummary.latest_speedtest.timestamp : null;
    applyTileHintWithAge('kpiSpeedDetail', 'kpiSpeedAge', 'ribbonSpeedCell', `Baza: ${nomDown} / ${nomUp} Mbps`, latestSpeedTs);
    document.getElementById('testModeBadge').innerText = (s.test_mode === 'selected' ? 'TYLKO WYBRANE' : 'WSZYSTKIE CELE');

    // Update Modal Speed elements
    document.getElementById('slaNominalDown').innerText = `z deklarowanych ${nomDown} Mbps`;
    document.getElementById('slaNominalUp').innerText = `z deklarowanych ${nomUp} Mbps`;
    document.getElementById('calcTheoMBs').innerText = `${cachedSettings.theoretical_max_download_mbs.toFixed(1)} MB/s`;
    document.getElementById('calcRealMBs').innerText = `${cachedSettings.practical_max_download_mbs.toFixed(1)} MB/s`;

    document.getElementById('calcTime1GB').innerText = formatSeconds(cachedSettings.transfer_time_1gb_sec);
    document.getElementById('calcTime10GB').innerText = formatSeconds(cachedSettings.transfer_time_10gb_sec);
    document.getElementById('calcTime50GB').innerText = formatSeconds(cachedSettings.transfer_time_10gb_sec * 5);
    document.getElementById('calcTime100GB').innerText = formatSeconds(cachedSettings.transfer_time_10gb_sec * 10);

    // Latest Speedtest Achievement %
    if (cachedSummary && cachedSummary.latest_speedtest) {
      const st = cachedSummary.latest_speedtest;
      document.getElementById('slaMeasuredDown').innerText = `${st.download_mbps.toFixed(1)} Mbps`;
      document.getElementById('slaMeasuredUp').innerText = `${st.upload_mbps.toFixed(1)} Mbps`;

      const pct = (st.download_mbps / nomDown) * 100.0;
      const badge = document.getElementById('slaRealizationBadge');
      badge.innerText = `OSIĄGNIĘTO: ${pct.toFixed(1)}% BAZY`;
      if (pct >= 85) {
        badge.style.background = 'rgba(16, 185, 129, 0.15)';
        badge.style.color = '#10b981';
      } else if (pct >= 60) {
        badge.style.background = 'rgba(245, 158, 11, 0.15)';
        badge.style.color = '#f59e0b';
      } else {
        badge.style.background = 'rgba(239, 68, 68, 0.2)';
        badge.style.color = '#ef4444';
      }
    }
    updateRibbonHealth();

    const threshMin = getOutageThresholdMin();
    const evtPersLbl = document.getElementById('evtPersistentLabel');
    if (evtPersLbl) evtPersLbl.innerText = `🔴 TRWAŁE (>${threshMin} min)`;
    const evtTransLbl = document.getElementById('evtTransientLabel');
    if (evtTransLbl) evtTransLbl.innerText = `⚡ CHWILOWE (<${threshMin} min)`;
    const tabPers = document.getElementById('evtFilterPersistent');
    if (tabPers) {
      tabPers.innerText = `🔴 Trwałe (>${threshMin} min)`;
      tabPers.title = `Awarie trwające ponad ${threshMin} min`;
    }
    const tabTrans = document.getElementById('evtFilterTransient');
    if (tabTrans) tabTrans.innerText = `⚡ Chwilowe (<${threshMin} min)`;

    // Auto-open settings modal on first run if not configured yet
    const isConfigured = s.is_configured === '1' || localStorage.getItem('netprobe_configured') === '1';
    if (!isConfigured && !window._firstRunPromptShown) {
      window._firstRunPromptShown = true;
      setTimeout(() => {
        openSettingsModal(true);
      }, 400);
    }
  } catch (err) {
    console.error('Fetch settings error:', err);
  }
}

function openSettingsModal(isFirstRun = false) {
  const banner = document.getElementById('firstRunWelcomeBanner');
  if (banner) {
    if (isFirstRun) {
      banner.classList.remove('hidden');
    } else {
      banner.classList.add('hidden');
    }
  }

  if (cachedSettings && cachedSettings.settings) {
    const s = cachedSettings.settings;
    document.getElementById('setNominalDown').value = s.nominal_download_mbps || 300;
    document.getElementById('setNominalUp').value = s.nominal_upload_mbps || 50;
    document.getElementById('setPingInterval').value = s.ping_interval_sec || 180;
    const auditInt = document.getElementById('setAuditInterval');
    if (auditInt) auditInt.value = s.audit_interval_min || 15;
    const speedInt = document.getElementById('setSpeedtestInterval');
    if (speedInt) speedInt.value = s.speedtest_interval_min || '10';
    document.getElementById('setTestMode').value = s.test_mode || 'all';

    const nightCheck = document.getElementById('setNightEnabled');
    if (nightCheck) nightCheck.checked = (s.night_sampling_enabled !== '0');
    const nStart = document.getElementById('setNightStartHour');
    if (nStart) nStart.value = s.night_start_hour || 23;
    const nEnd = document.getElementById('setNightEndHour');
    if (nEnd) nEnd.value = s.night_end_hour || 7;
    const nInt = document.getElementById('setNightInterval');
    if (nInt) nInt.value = s.night_interval_sec || 60;

    document.getElementById('setPingThreshold').value = s.ping_threshold_ms || 60;
    document.getElementById('setLossThreshold').value = s.packet_loss_threshold_percent || 5;
    document.getElementById('setSpeedThreshold').value = s.speed_threshold_percent || 70;
    const outageThresh = document.getElementById('setOutageThresholdMin');
    if (outageThresh) outageThresh.value = s.outage_threshold_min || 1;

    const mtrTarget = document.getElementById('setMtrTarget');
    if (mtrTarget) mtrTarget.value = s.mtr_default_target || '8.8.8.8';
    const autoMtr = document.getElementById('setAutoMtrMode');
    if (autoMtr) autoMtr.value = s.auto_mtr_mode || 'failed';

    const speedEngine = document.getElementById('setSpeedtestEngine');
    if (speedEngine) speedEngine.value = s.speedtest_default_engine || 'rotate';

    const tgEnabled = document.getElementById('setTrafficGuardEnabled');
    if (tgEnabled) tgEnabled.value = (s.traffic_guard_enabled !== '0' ? '1' : '0');
    const tgThresh = document.getElementById('setTrafficGuardThreshold');
    if (tgThresh) tgThresh.value = s.traffic_guard_threshold_mbps || '2.0';
    const tgMode = document.getElementById('setTrafficGuardMode');
    if (tgMode) tgMode.value = s.traffic_guard_mode || 'warn';

    const whEnabled = document.getElementById('setWebhookEnabled');
    if (whEnabled) whEnabled.value = (s.webhook_enabled === '1' ? '1' : '0');
    const whType = document.getElementById('setWebhookType');
    if (whType) whType.value = s.webhook_type || 'auto';
    const whUrl = document.getElementById('setWebhookUrl');
    if (whUrl) whUrl.value = s.webhook_url || '';
    const whCd = document.getElementById('setWebhookCooldown');
    if (whCd) whCd.value = s.webhook_cooldown_sec || '120';

    updateCalcLivePreview();
  }
  openModal('modalSettings');
}

function updateCalcLivePreview() {
  const down = parseFloat(document.getElementById('setNominalDown').value) || 300;
  const realMBs = (down * 0.94) / 8.0;
  const time1GB = 1024.0 / realMBs;
  document.getElementById('calcPreviewText').innerText = 
    `Maksymalny transfer: ~${realMBs.toFixed(1)} MB/s (plik 1 GB w ~${formatSeconds(time1GB)})`;
}

async function testTrafficGuardLive() {
  const resultEl = document.getElementById('tgTestResult');
  const btn = document.getElementById('btnTestTrafficGuard');
  if (!resultEl) return;
  if (btn) btn.disabled = true;
  resultEl.innerHTML = '<span class="pulse-blue" style="display:inline-block; width:8px; height:8px; border-radius:50%; margin-right:4px;"></span> Pomiar tła interfejsu w toku (~1.2s)...';

  try {
    const res = await fetch('/api/traffic-guard/check');
    const data = await res.json();
    if (data.status === 'CLEAR') {
      resultEl.innerHTML = `<span class="tg-badge tg-clear">🛡️ CISZA: ${data.traffic_mbps.toFixed(2)} Mbps (próg: ${data.threshold_mbps.toFixed(1)} Mbps) - Gotowy do pomiaru</span>`;
    } else if (data.status === 'BUSY') {
      resultEl.innerHTML = `<span class="tg-badge tg-busy">⚠️ RUCH W TLE: ${data.traffic_mbps.toFixed(2)} Mbps > ${data.threshold_mbps.toFixed(1)} Mbps (Wykryto aktywność LAN/hosta)</span>`;
    } else {
      resultEl.innerHTML = `<span class="tg-badge tg-disabled">⚪ ${data.message || 'Strażnik wyłączony'}</span>`;
    }
  } catch (err) {
    resultEl.innerHTML = `<span style="color:#f87171;">Błąd testu Traffic Guard: ${err.message}</span>`;
  } finally {
    if (btn) btn.disabled = false;
  }
}

async function testWebhookLive() {
  const resultEl = document.getElementById('webhookTestResult');
  const btn = document.getElementById('btnTestWebhook');
  if (!resultEl) return;

  if (btn) btn.disabled = true;
  resultEl.innerHTML = '<span style="color:#38bdf8;">Wysyłanie testowego powiadomienia...</span>';
  try {
    const res = await fetch('/api/alerts/test', { method: 'POST' });
    const data = await res.json();
    if (res.ok) {
      resultEl.innerHTML = '<span style="color:#10b981;">✅ Powiadomienie testowe wysłane pomyślnie!</span>';
    } else {
      resultEl.innerHTML = `<span style="color:#f87171;">❌ ${data.error || 'Błąd wysyłki webhooka'}</span>`;
    }
  } catch (err) {
    resultEl.innerHTML = `<span style="color:#f87171;">Błąd testu webhooka: ${err.message}</span>`;
  } finally {
    if (btn) btn.disabled = false;
  }
}

async function saveSettings(e) {
  e.preventDefault();
  const payload = {
    nominal_download_mbps: document.getElementById('setNominalDown').value,
    nominal_upload_mbps: document.getElementById('setNominalUp').value,
    ping_interval_sec: document.getElementById('setPingInterval').value,
    audit_interval_min: document.getElementById('setAuditInterval') ? document.getElementById('setAuditInterval').value : '15',
    speedtest_interval_min: document.getElementById('setSpeedtestInterval') ? document.getElementById('setSpeedtestInterval').value : '10',
    night_sampling_enabled: document.getElementById('setNightEnabled').checked ? '1' : '0',
    night_start_hour: document.getElementById('setNightStartHour').value,
    night_end_hour: document.getElementById('setNightEndHour').value,
    night_interval_sec: document.getElementById('setNightInterval').value,
    test_mode: document.getElementById('setTestMode').value,
    ping_threshold_ms: document.getElementById('setPingThreshold').value,
    packet_loss_threshold_percent: document.getElementById('setLossThreshold').value,
    speed_threshold_percent: document.getElementById('setSpeedThreshold').value,
    speedtest_default_engine: (document.getElementById('setSpeedtestEngine') ? document.getElementById('setSpeedtestEngine').value : 'rotate') || 'rotate',
    outage_threshold_min: (document.getElementById('setOutageThresholdMin') ? document.getElementById('setOutageThresholdMin').value : '1') || '1',
    traffic_guard_enabled: (document.getElementById('setTrafficGuardEnabled') ? document.getElementById('setTrafficGuardEnabled').value : '1') || '1',
    traffic_guard_threshold_mbps: (document.getElementById('setTrafficGuardThreshold') ? document.getElementById('setTrafficGuardThreshold').value : '2.0') || '2.0',
    traffic_guard_mode: (document.getElementById('setTrafficGuardMode') ? document.getElementById('setTrafficGuardMode').value : 'warn') || 'warn',
    webhook_enabled: (document.getElementById('setWebhookEnabled') ? document.getElementById('setWebhookEnabled').value : '0') || '0',
    webhook_type: (document.getElementById('setWebhookType') ? document.getElementById('setWebhookType').value : 'auto') || 'auto',
    webhook_url: (document.getElementById('setWebhookUrl') ? document.getElementById('setWebhookUrl').value.trim() : ''),
    webhook_cooldown_sec: (document.getElementById('setWebhookCooldown') ? document.getElementById('setWebhookCooldown').value : '120') || '120',
    mtr_default_target: (document.getElementById('setMtrTarget') ? document.getElementById('setMtrTarget').value.trim() : '8.8.8.8') || '8.8.8.8',
    auto_mtr_mode: (document.getElementById('setAutoMtrMode') ? document.getElementById('setAutoMtrMode').value : 'failed') || 'failed',
    is_configured: '1',
    data_retention_days: "14"
  };

  try {
    const res = await fetch('/api/settings', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload)
    });
    if (res.ok) {
      localStorage.setItem('netprobe_configured', '1');
      closeModal('modalSettings');
      await fetchSettings();
      await fetchIncidents();
      await fetchStatus();
      await fetchTargets();
      alert('Ustawienia i progi monitoringu zapisane pomyślnie.');
    } else {
      alert('Błąd zapisywania ustawień');
    }
  } catch (err) {
    alert('Błąd sieciowy przy zapisywaniu ustawień');
  }
}

// -------------------------------------------------------------------
// Modal Open / Close & High-Res Views
// -------------------------------------------------------------------
function openModal(id) {
  const el = document.getElementById(id);
  if (!el) return;
  el.classList.remove('hidden');

  if (id === 'modalPing') {
    setTimeout(initOrUpdateModalPing, 50);
  } else if (id === 'modalLoss') {
    setTimeout(initOrUpdateModalLoss, 50);
  } else if (id === 'modalSpeed') {
    setTimeout(initOrUpdateModalSpeed, 50);
  } else if (id === 'modalBufferbloat') {
    fetchBufferbloatHistory();
  } else if (id === 'modalDNS') {
    fetchDNSComparison();
  } else if (id === 'modalEvents') {
    fetchIncidents();
  }
}

function closeModal(id) {
  const el = document.getElementById(id);
  if (el) {
    if (el.classList.contains('modal-blocking') && isAuditRunning) {
      return;
    }
    el.classList.add('hidden');
    if (id === 'modalSettings') {
      localStorage.setItem('netprobe_configured', '1');
    }
  }
}

function initOrUpdateModalPing() {
  const ctx = document.getElementById('modalPingCanvas').getContext('2d');
  if (modalPingChart) {
    modalPingChart.destroy();
  }

  modalPingChart = new Chart(ctx, {
    type: 'line',
    data: {
      labels: [],
      datasets: [
        { label: 'Router domowy', data: [], borderColor: '#10b981', backgroundColor: 'rgba(16, 185, 129, 0.05)', tension: 0.15, pointRadius: 1, borderWidth: 2, spanGaps: true },
        { label: 'Najbliższy węzeł', data: [], borderColor: '#38bdf8', backgroundColor: 'rgba(56, 189, 248, 0.05)', tension: 0.15, pointRadius: 1, borderWidth: 2, spanGaps: true },
        { label: 'Internet (8.8.8.8)', data: [], borderColor: '#a855f7', backgroundColor: 'rgba(168, 85, 247, 0.05)', tension: 0.15, pointRadius: 1, borderWidth: 2, spanGaps: true },
        { label: 'Własne cele', data: [], borderColor: '#f59e0b', backgroundColor: 'rgba(245, 158, 11, 0.05)', tension: 0.15, pointRadius: 1, borderWidth: 2, spanGaps: true }
      ]
    },
    options: {
      responsive: true,
      maintainAspectRatio: false,
      scales: {
        x: { grid: { color: 'rgba(255,255,255,0.03)' }, ticks: { color: '#808a9d', font: { family: 'ui-monospace, monospace' } } },
        y: { grid: { color: 'rgba(255,255,255,0.04)' }, ticks: { color: '#808a9d', font: { family: 'ui-monospace, monospace' } }, beginAtZero: true }
      },
      plugins: {
        legend: { display: true, labels: { color: '#e2e8f0', font: { family: 'ui-monospace, monospace', size: 11 } } }
      }
    }
  });

  updateModalPingView();
}

function updateModalPingView() {
  if (!modalPingChart || !cachedSeriesPoints || cachedSeriesPoints.length === 0) return;

  const points = cachedSeriesPoints;
  const allValues = [];

  if (activeModalFilter === 'all') {
    // Multi-Ping comparison across all target groups (including 1.1.1.1 & 9.9.9.9)
    points.forEach(p => { if (p.avg_rtt > 0) allValues.push(p.avg_rtt); });
    const built = buildMultiPingSeries(points, points.length <= 18 ? 3 : 1);
    modalPingChart.options.interaction = { mode: 'nearest', axis: 'xy', intersect: false };
    modalPingChart.data.labels = built.labels;
    modalPingChart.data.datasets = built.datasets;
    modalPingChart.update();
  } else {
    modalPingChart.options.interaction = { mode: 'index', intersect: false };
    // Dedicated SmokePing mode for single target (Mediana P50 + Chmura Min..P95..Max + Avg + Max Spike)
    const targetMap = new Map();
    points.forEach(p => {
      if (activeModalFilter === 'dns' && p.target !== '8.8.8.8' && p.target_type !== 'dns') return;
      if (activeModalFilter !== 'dns' && p.target_type !== activeModalFilter) return;

      const t = formatTime(p.time);
      targetMap.set(t, {
        min: p.rtt_min > 0 ? p.rtt_min : (p.avg_rtt * 0.9),
        avg: p.avg_rtt,
        max: p.rtt_max > 0 ? p.rtt_max : (p.avg_rtt * 1.1),
        p50: p.rtt_p50 > 0 ? p.rtt_p50 : p.avg_rtt,
        p95: p.rtt_p95 > 0 ? p.rtt_p95 : (p.rtt_max > 0 ? p.rtt_max : p.avg_rtt)
      });
      if (p.avg_rtt > 0) allValues.push(p.avg_rtt);
    });

    const labels = Array.from(targetMap.keys());
    const minData = [], avgData = [], p50Data = [], p95Data = [], maxData = [];
    labels.forEach(t => {
      const e = targetMap.get(t);
      minData.push(e.min);
      avgData.push(e.avg);
      p50Data.push(e.p50);
      p95Data.push(e.p95);
      maxData.push(e.max);
    });

    const dynR = labels.length <= 3 ? 3 : 0;
    modalPingChart.data.labels = labels;
    modalPingChart.data.datasets = [
      { label: 'Rozrzut P95 (Chmura)', data: p95Data, fill: '+1', backgroundColor: 'rgba(56, 189, 248, 0.16)', borderColor: 'rgba(56, 189, 248, 0.45)', borderWidth: 1, pointRadius: 0, spanGaps: true },
      { label: 'Rozrzut Min (Podstawa)', data: minData, fill: false, borderColor: 'rgba(56, 189, 248, 0.45)', borderWidth: 1, pointRadius: 0, spanGaps: true },
      { label: 'Mediana P50', data: p50Data, fill: false, borderColor: '#38bdf8', borderWidth: 2.5, tension: 0.15, pointRadius: dynR, spanGaps: true },
      { label: 'Średnia (Avg)', data: avgData, fill: false, borderColor: '#fbbf24', borderWidth: 1.5, borderDash: [4, 4], tension: 0.15, pointRadius: 0, spanGaps: true },
      { label: 'Max Spike', data: maxData, fill: false, borderColor: 'rgba(244, 63, 94, 0.4)', borderWidth: 1, borderDash: [2, 2], pointRadius: 0, spanGaps: true }
    ];
    modalPingChart.update();
  }

  // Compute statistical breakdown & SmokePing distribution
  if (allValues.length > 0) {
    allValues.sort((a, b) => a - b);
    const min = allValues[0];
    const max = allValues[allValues.length - 1];
    const sum = allValues.reduce((acc, v) => acc + v, 0);
    const avg = sum / allValues.length;
    const p50 = allValues[Math.floor(allValues.length * 0.50)] || avg;
    const p95 = allValues[Math.floor(allValues.length * 0.95)] || max;
    const p99 = allValues[Math.floor(allValues.length * 0.99)] || max;
    const smokeSpread = Math.max(0, p95 - min);

    const minEl = document.getElementById('modalMinPing');
    if (minEl) minEl.innerText = `${min.toFixed(1)} ms`;
    const p50El = document.getElementById('modalP50Ping');
    if (p50El) p50El.innerText = `${p50.toFixed(1)} ms`;
    const avgEl = document.getElementById('modalAvgPing');
    if (avgEl) avgEl.innerText = `${avg.toFixed(1)} ms`;
    const p95El = document.getElementById('modalP95Ping');
    if (p95El) p95El.innerText = `${p95.toFixed(1)} ms`;
    const maxEl = document.getElementById('modalMaxPing');
    if (maxEl) maxEl.innerText = `${p99.toFixed(1)} ms`;
    const jitterEl = document.getElementById('modalJitterPing');
    if (jitterEl) jitterEl.innerText = `±${cachedSummary ? cachedSummary.avg_jitter_ms.toFixed(1) : '1.2'} ms`;
    const spreadEl = document.getElementById('modalSmokeSpreadPing');
    if (spreadEl) spreadEl.innerText = `±${smokeSpread.toFixed(1)} ms`;

    // Compute Heatmap Buckets
    let bUltra = 0, bGood = 0, bFair = 0, bHigh = 0, bCrit = 0;
    allValues.forEach(v => {
      if (v < 15) bUltra++;
      else if (v <= 30) bGood++;
      else if (v <= 60) bFair++;
      else if (v <= 100) bHigh++;
      else bCrit++;
    });
    const total = allValues.length;
    const pctUltra = ((bUltra / total) * 100).toFixed(1);
    const pctGood = ((bGood / total) * 100).toFixed(1);
    const pctFair = ((bFair / total) * 100).toFixed(1);
    const pctHigh = ((bHigh / total) * 100).toFixed(1);
    const pctCrit = ((bCrit / total) * 100).toFixed(1);

    const barU = document.getElementById('hmBarUltra');
    if (barU) barU.style.width = `${pctUltra}%`;
    const barG = document.getElementById('hmBarGood');
    if (barG) barG.style.width = `${pctGood}%`;
    const barF = document.getElementById('hmBarFair');
    if (barF) barF.style.width = `${pctFair}%`;
    const barH = document.getElementById('hmBarHigh');
    if (barH) barH.style.width = `${pctHigh}%`;
    const barC = document.getElementById('hmBarCrit');
    if (barC) barC.style.width = `${pctCrit}%`;

    const txtU = document.getElementById('hmPctUltra');
    if (txtU) txtU.innerText = `${pctUltra}% (${bUltra})`;
    const txtG = document.getElementById('hmPctGood');
    if (txtG) txtG.innerText = `${pctGood}% (${bGood})`;
    const txtF = document.getElementById('hmPctFair');
    if (txtF) txtF.innerText = `${pctFair}% (${bFair})`;
    const txtH = document.getElementById('hmPctHigh');
    if (txtH) txtH.innerText = `${pctHigh}% (${bHigh})`;
    const txtC = document.getElementById('hmPctCrit');
    if (txtC) txtC.innerText = `${pctCrit}% (${bCrit})`;

    const cntEl = document.getElementById('heatmapSampleCount');
    if (cntEl) cntEl.innerText = `${total} próbek`;

    const mosPingEl = document.getElementById('modalMosPing');
    const mosQualEl = document.getElementById('modalMosQuality');
    if (mosPingEl) {
      if (cachedSummary && cachedSummary.mos_score !== undefined && cachedSummary.mos_score > 0) {
        mosPingEl.innerText = `${cachedSummary.mos_score.toFixed(1)} / 4.5`;
        let qualCol = '#34d399';
        if (cachedSummary.mos_score < 3.8) {
          qualCol = '#f87171';
        } else if (cachedSummary.mos_score < 4.2) {
          qualCol = '#fbbf24';
        }
        mosPingEl.style.color = qualCol;

        if (mosQualEl) {
          let qual = cachedSummary.mos_quality || 'Dobra jakość';
          if (qual.includes('(')) {
            qual = qual.substring(0, qual.indexOf('(')).trim();
          }
          mosQualEl.innerText = qual;
          mosQualEl.style.color = qualCol;
        }
      } else {
        mosPingEl.innerText = '-- / 4.5';
        mosPingEl.style.color = '';
        if (mosQualEl) {
          mosQualEl.innerText = '--';
          mosQualEl.style.color = '';
        }
      }
    }
  }
}

function initOrUpdateModalLoss() {
  const ctx = document.getElementById('modalLossCanvas').getContext('2d');
  if (modalLossChart) modalLossChart.destroy();

  modalLossChart = new Chart(ctx, {
    type: 'bar',
    data: {
      labels: lossChart.data.labels,
      datasets: [{ label: 'Utrata pakietów (%)', data: lossChart.data.datasets[0].data, backgroundColor: '#ef4444' }]
    },
    plugins: [lossStatusPlugin],
    options: {
      responsive: true,
      maintainAspectRatio: false,
      scales: {
        x: { grid: { color: 'rgba(255,255,255,0.03)' }, ticks: { color: '#808a9d', font: { family: 'ui-monospace, monospace' } } },
        y: { grid: { color: 'rgba(255,255,255,0.04)' }, ticks: { color: '#808a9d', font: { family: 'ui-monospace, monospace' } }, min: 0, max: 100 }
      }
    }
  });
}

function initOrUpdateModalSpeed() {
  const ctx = document.getElementById('modalSpeedCanvas').getContext('2d');
  if (modalSpeedChart) modalSpeedChart.destroy();

  modalSpeedChart = new Chart(ctx, {
    type: 'bar',
    data: {
      labels: speedChart.data.labels,
      datasets: [
        { label: 'Pobieranie (Mbps)', data: speedChart.data.datasets[0].data, backgroundColor: '#3b82f6', borderRadius: 4 },
        { label: 'Wysyłanie (Mbps)', data: speedChart.data.datasets[1].data, backgroundColor: '#8b5cf6', borderRadius: 4 }
      ]
    },
    plugins: [speedStatusPlugin],
    options: {
      responsive: true,
      maintainAspectRatio: false,
      scales: {
        x: { grid: { color: 'rgba(255,255,255,0.03)' }, ticks: { color: '#808a9d', font: { family: 'ui-monospace, monospace' } } },
        y: { grid: { color: 'rgba(255,255,255,0.04)' }, ticks: { color: '#808a9d', font: { family: 'ui-monospace, monospace' } }, beginAtZero: true }
      }
    }
  });
}

// -------------------------------------------------------------------
// Actions & Handlers
// -------------------------------------------------------------------
async function runSpeedtest(engine) {
  if (!engine || typeof engine !== 'string') {
    const sel = document.getElementById('quickSpeedtestEngineSelect');
    engine = sel ? sel.value : 'ookla';
  }

  try {
    const btn = document.getElementById('runSpeedtestBtn');
    if (btn) {
      btn.disabled = true;
      btn.innerHTML = '<span class="btn-dot pulse-blue"></span> TEST W TOKU...';
    }

    const modalIndicator = document.getElementById('modalSpeedRunningIndicator');
    if (modalIndicator) modalIndicator.classList.remove('hidden');

    const modalBtns = document.querySelectorAll('.modal-run-engine-btn');
    modalBtns.forEach(b => { b.disabled = true; });

    const res = await fetch(`/api/speedtest/run?engine=${encodeURIComponent(engine)}`, { method: 'POST' });
    if (!res.ok) {
      const err = await res.json();
      alert(err.error || 'Błąd uruchamiania Speedtest');
    }
  } catch (err) {
    alert('Błąd sieciowy przy uruchamianiu Speedtest');
  }
}

async function runBufferbloat() {
  try {
    const btn = document.getElementById('runBufferbloatBtn');
    const modalBtn = document.getElementById('bbModalRunBtn');
    if (btn) {
      btn.disabled = true;
      btn.innerHTML = '<span class="btn-dot pulse-purple"></span> TEST W TOKU...';
    }
    if (modalBtn) {
      modalBtn.disabled = true;
      modalBtn.innerText = 'TEST W TOKU (PROSIMY CZEKAĆ)...';
    }

    const res = await fetch('/api/bufferbloat/run', { method: 'POST' });
    if (!res.ok) {
      const err = await res.json();
      alert(err.error || 'Błąd uruchamiania Bufferbloat');
    }
  } catch (err) {
    alert('Błąd sieciowy przy uruchamianiu Bufferbloat');
  }
}

async function fetchBufferbloatHistory() {
  try {
    const res = await fetch(`/api/bufferbloat/history?range=${currentRange}`);
    const list = await res.json();
    cachedBufferbloat = list;

    const tbody = document.getElementById('bbHistoryTableBody');
    if (tbody) {
      if (!list || list.length === 0) {
        tbody.innerHTML = '<tr><td colspan="6" class="text-center text-muted" style="padding: 1.5rem;">Brak zarejestrowanych testów Bufferbloat. Kliknij przycisk powyżej, aby wykonać pierwszy test.</td></tr>';
      } else {
        tbody.innerHTML = list.map(b => {
          const dt = new Date(b.timestamp);
          const dateStr = dt.toLocaleDateString('pl-PL', { day: '2-digit', month: '2-digit' }) + ' ' +
                          dt.toLocaleTimeString('pl-PL', { hour: '2-digit', minute: '2-digit', second: '2-digit' });
          const gClass = `grade-badge-sm grade-${b.grade.toLowerCase().replace('+', '-plus')}`;
          return `
            <tr>
              <td class="mono" style="color: #cbd5e1;">${dateStr}</td>
              <td><span class="${gClass}">${b.grade}</span></td>
              <td class="mono">${b.idle_rtt.toFixed(1)} ms</td>
              <td class="mono highlight-cyan">${b.download_rtt.toFixed(1)} ms <span style="color:#fbbf24; font-size:0.75rem;">(+${b.download_delta.toFixed(1)} ms)</span></td>
              <td class="mono highlight-purple">${b.upload_rtt.toFixed(1)} ms <span style="color:#fbbf24; font-size:0.75rem;">(+${b.upload_delta.toFixed(1)} ms)</span></td>
              <td class="mono" style="color: #94a3b8;">↓${b.download_mbps.toFixed(0)} / ↑${b.upload_mbps.toFixed(0)} Mbps</td>
            </tr>
          `;
        }).join('');
      }
    }

    if (list && list.length > 0) {
      const latest = list[0];
      const medalEl = document.getElementById('bbModalGradeMedal');
      const verdictEl = document.getElementById('bbModalVerdict');
      if (medalEl) {
        medalEl.innerText = latest.grade;
        medalEl.className = `grade-medal grade-${latest.grade.toLowerCase().replace('+', '-plus')}`;
      }
      if (verdictEl) {
        let verdict = 'Wzorowe opóźnienie (brak kolejkowania)';
        if (latest.grade === 'A') verdict = 'Bardzo dobre zarządzanie buforem';
        else if (latest.grade === 'B') verdict = 'Dobre (minimalne wahania w grach)';
        else if (latest.grade === 'C') verdict = 'Zauważalny wzrost opóźnień (lag)';
        else if (latest.grade === 'D' || latest.grade === 'F') verdict = 'Krytyczny Bufferbloat (zalecane SQM)';
        verdictEl.innerText = verdict;
      }

      document.getElementById('bbModalIdleRtt').innerText = `${latest.idle_rtt.toFixed(1)} ms`;
      document.getElementById('bbModalDownloadRtt').innerText = `${latest.download_rtt.toFixed(1)} ms`;
      document.getElementById('bbModalDownloadDelta').innerText = `+${latest.download_delta.toFixed(1)} ms delta`;
      document.getElementById('bbModalDownloadSpeed').innerText = `Przepustowość: ${latest.download_mbps.toFixed(1)} Mbps`;

      document.getElementById('bbModalUploadRtt').innerText = `${latest.upload_rtt.toFixed(1)} ms`;
      document.getElementById('bbModalUploadDelta').innerText = `+${latest.upload_delta.toFixed(1)} ms delta`;
      document.getElementById('bbModalUploadSpeed').innerText = `Przepustowość: ${latest.upload_mbps.toFixed(1)} Mbps`;

      const recDesc = document.getElementById('bbModalRecDesc');
      if (recDesc && latest.recommendation) {
        recDesc.innerText = latest.recommendation;
      }
    }
  } catch (err) {
    console.error('Fetch bufferbloat history error:', err);
  }
}

async function fetchDNSComparison() {
  try {
    const res = await fetch(`/api/dns/comparison?range=${currentRange}`);
    const stats = await res.json();
    cachedDNSStats = stats;

    const grid = document.getElementById('dnsResolversGrid');
    if (!grid) return;

    if (!stats || stats.length === 0) {
      grid.innerHTML = '<div class="matrix-empty" style="color: #94a3b8; padding: 2rem;">Trwa zbieranie próbek z resolverów DNS (system, 8.8.8.8, 9.9.9.9, 208.67.222.222)...</div>';
      return;
    }

    const fastest = stats.find(s => s.is_fastest) || stats[0];
    const systemDNS = stats.find(s => s.resolver === 'system');

    const bestTitleEl = document.getElementById('dnsBestTitle');
    const bestDescEl = document.getElementById('dnsBestDesc');

    if (bestTitleEl && fastest) {
      bestTitleEl.innerText = `⚡ Najszybszy resolver: ${fastest.label} (${fastest.avg_duration_ms.toFixed(1)} ms)`;
    }
    if (bestDescEl && fastest) {
      if (systemDNS && systemDNS.resolver !== fastest.resolver && systemDNS.avg_duration_ms > fastest.avg_duration_ms) {
        const diffMs = systemDNS.avg_duration_ms - fastest.avg_duration_ms;
        const diffPct = ((diffMs / systemDNS.avg_duration_ms) * 100).toFixed(0);
        bestDescEl.innerText = `${fastest.label} odpowiada średnio o ${diffMs.toFixed(1)} ms (${diffPct}%) szybciej niż domyślny DNS Twojego operatora ISP (${systemDNS.avg_duration_ms.toFixed(1)} ms). Zmiana DNS na routerze wyraźnie przyspieszy otwieranie stron WWW.`;
      } else {
        bestDescEl.innerText = `${fastest.label} zapewnia najkrótszy czas odpowiedzi (${fastest.avg_duration_ms.toFixed(1)} ms) oraz 100% skuteczność zapytań we wskazanym okresie telemetrycznym.`;
      }
    }

    // Determine max avg for percentage bar scaling
    const maxDuration = Math.max(...stats.map(s => s.avg_duration_ms), 50.0);

    grid.innerHTML = stats.map(s => {
      const isFastestClass = s.is_fastest ? 'is-fastest' : '';
      const fastestBadge = s.is_fastest ? '<span class="dns-fastest-pill">NAJSZYBSZY ⚡</span>' : '';
      const pct = Math.min(100, Math.max(10, (s.avg_duration_ms / maxDuration) * 100));

      let barClass = 'bar-fast';
      if (s.avg_duration_ms > 40) barClass = 'bar-slow';
      else if (s.avg_duration_ms > 20) barClass = 'bar-medium';

      return `
        <div class="dns-card ${isFastestClass}">
          <div class="dns-card-head">
            <span class="dns-name">${s.label}</span>
            ${fastestBadge}
          </div>
          <div class="dns-time-display">
            <span class="dns-time-val mono">${s.avg_duration_ms.toFixed(1)}</span>
            <span class="dns-time-unit">ms</span>
          </div>
          <div class="dns-bar-container" title="Czas odpowiedzi: ${s.avg_duration_ms.toFixed(1)} ms">
            <div class="dns-bar ${barClass}" style="width: ${pct}%;"></div>
          </div>
          <div class="dns-details-list">
            <div>Adres / Typ: <strong style="color:#e2e8f0;">${s.resolver}</strong></div>
            <div>Min / Max: <span style="color:#38bdf8;">${s.min_duration_ms.toFixed(1)}</span> / <span style="color:#fbbf24;">${s.max_duration_ms.toFixed(1)} ms</span></div>
            <div>Przetestowano: <strong>${s.total_queries} zapytań</strong> (Sukces: ${s.success_rate.toFixed(1)}%)</div>
          </div>
        </div>
      `;
    }).join('');

  } catch (err) {
    console.error('Fetch DNS comparison error:', err);
  }
}

async function runMTR(target) {
  try {
    const btn = document.getElementById('runMtrBtn');
    const secBtn = document.getElementById('sectionRunMtrBtn');

    if (!target) {
      const sel = document.getElementById('mtrTargetSelect');
      if (sel && sel.value) {
        target = sel.value;
      } else if (cachedSettings && cachedSettings.settings && cachedSettings.settings.mtr_default_target) {
        target = cachedSettings.settings.mtr_default_target;
      } else {
        target = '8.8.8.8';
      }
    }

    if (btn) {
      btn.disabled = true;
      btn.innerHTML = '<span class="btn-dot pulse-amber"></span> TRACE W TOKU...';
    }
    if (secBtn) {
      secBtn.disabled = true;
      secBtn.innerHTML = '<span class="btn-dot pulse-amber"></span> TRACE W TOKU...';
    }

    const url = target ? `/api/mtr/run?target=${encodeURIComponent(target)}` : '/api/mtr/run';
    await fetch(url, { method: 'POST' });
    setTimeout(() => {
      if (btn) {
        btn.disabled = false;
        btn.innerHTML = '<span class="btn-dot pulse-amber"></span> TRASA MTR';
      }
      if (secBtn) {
        secBtn.disabled = false;
        secBtn.innerHTML = '<span class="btn-dot pulse-amber"></span> TRASA MTR';
      }
      fetchMTR();
    }, 8000);
  } catch (err) {
    alert('Błąd wywoływania MTR');
  }
}

async function triggerCustomMTR(target) {
  try {
    const btn = document.getElementById('modalRunMtrBtn');
    btn.disabled = true;
    btn.innerHTML = 'TRWA TRACE...';

    await fetch(`/api/mtr/run?target=${encodeURIComponent(target)}`, { method: 'POST' });
    setTimeout(() => {
      btn.disabled = false;
      btn.innerHTML = '<span class="btn-dot pulse-amber"></span> URUCHOM MTR DO TEGO CELU';
      fetchMTR();
    }, 8000);
  } catch (err) {
    alert('Błąd wywoływania MTR');
  }
}

async function refreshGeo() {
  try {
    await fetch('/api/geo/refresh', { method: 'POST' });
    setTimeout(fetchStatus, 2000);
  } catch (err) {
    console.error('Refresh geo error:', err);
  }
}

async function addTarget(e) {
  e.preventDefault();
  const hostInput = document.getElementById('targetHostInput');
  const labelInput = document.getElementById('targetLabelInput');
  const host = hostInput.value.trim();
  const label = labelInput.value.trim();

  if (!host) return;

  try {
    const res = await fetch('/api/targets', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ host, label })
    });
    if (!res.ok) {
      const err = await res.json();
      alert(err.error || 'Błąd dodawania celu');
      return;
    }
    hostInput.value = '';
    labelInput.value = '';
    fetchTargets();
  } catch (err) {
    alert('Błąd sieciowy');
  }
}

async function deleteTarget(id) {
  if (!confirm('Czy na pewno chcesz usunąć ten cel pomiarowy?')) return;
  try {
    const res = await fetch(`/api/targets?id=${id}`, { method: 'DELETE' });
    if (res.ok) {
      fetchTargets();
    }
  } catch (err) {
    alert('Błąd usuwania celu');
  }
}

// -------------------------------------------------------------------
// Format Helpers
// -------------------------------------------------------------------
function formatTime(isoStr) {
  if (!isoStr) return '';
  const d = new Date(isoStr);
  if (currentRange === '1h' || currentRange === '6h' || currentRange === '24h') {
    return d.toLocaleTimeString('pl-PL', { hour: '2-digit', minute: '2-digit' });
  }
  return `${d.toLocaleDateString('pl-PL', { day: '2-digit', month: '2-digit' })} ${d.toLocaleTimeString('pl-PL', { hour: '2-digit', minute: '2-digit' })}`;
}

function formatDuration(sec) {
  if (sec < 60) return `${sec}s`;
  const min = Math.floor(sec / 60);
  const remSec = sec % 60;
  if (min < 60) return `${min}m ${remSec}s`;
  const hr = Math.floor(min / 60);
  const remMin = min % 60;
  return `${hr}h ${remMin}m`;
}

function formatSeconds(sec) {
  if (!sec || isNaN(sec)) return '--';
  if (sec < 60) return `~${sec.toFixed(0)} sek`;
  const min = sec / 60;
  if (min < 60) return `~${min.toFixed(1)} min`;
  const hr = min / 60;
  return `~${hr.toFixed(1)} godz.`;
}

function formatRelativeTime(isoStr) {
  if (!isoStr) return '';
  const diffSec = Math.floor((new Date() - new Date(isoStr)) / 1000);
  if (diffSec < 60) return 'przed chwilą';
  if (diffSec < 3600) return `${Math.floor(diffSec / 60)} min temu`;
  if (diffSec < 86400) return `${Math.floor(diffSec / 3600)}h temu`;
  return new Date(isoStr).toLocaleDateString('pl-PL');
}

function formatIntervalDesc(sec) {
  if (!sec) return '3 min';
  if (sec % 60 === 0) return `${sec / 60} min`;
  return `${sec}s`;
}

function escapeHtml(str) {
  if (!str) return '';
  return String(str)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#039;');
}

// ===================================================================
// FULL AUDIT SUITE & PDF GENERATION
// ===================================================================

async function runFullAudit() {
  if (isAuditRunning) return;
  
  // Reset UI
  isAuditRunning = true;
  document.getElementById('auditProgressFill').style.width = '5%';
  document.getElementById('auditPercentBadge').innerText = '5%';
  document.getElementById('auditStepLabel').innerText = 'Krok 1 z 5: Badanie opóźnień i jitteru';
  document.getElementById('auditStatusMsg').innerHTML = '<span class="audit-spinner"></span> Inicjalizacja środowiska pomiarowego...';
  
  for (let i = 1; i <= 5; i++) {
    const item = document.getElementById(`stageItem${i}`);
    const badge = document.getElementById(`stageBadge${i}`);
    if (item) item.className = 'audit-stage-item' + (i === 1 ? ' running' : '');
    if (badge) {
      badge.className = 'stage-badge' + (i === 1 ? ' badge-running' : '');
      badge.innerText = (i === 1 ? 'W TRAKCIE...' : 'OCZEKUJE');
    }
  }

  const resultCard = document.getElementById('auditResultCard');
  if (resultCard) resultCard.classList.add('hidden');
  const closeBtn = document.getElementById('auditModalCloseBtn');
  if (closeBtn) closeBtn.classList.add('hidden');

  openModal('modalAuditProgress');

  try {
    const res = await fetch('/api/audit/run', { method: 'POST' });
    if (!res.ok) {
      const err = await res.json();
      alert(err.error || 'Błąd uruchamiania audytu');
      isAuditRunning = false;
      closeModal('modalAuditProgress');
      return;
    }

    if (auditPollTimer) clearInterval(auditPollTimer);
    auditPollTimer = setInterval(pollAuditStatus, 1200);
  } catch (err) {
    alert('Błąd sieciowy przy uruchamianiu audytu');
    isAuditRunning = false;
    closeModal('modalAuditProgress');
  }
}

async function pollAuditStatus() {
  try {
    const res = await fetch('/api/audit/status');
    const status = await res.json();

    const progressFill = document.getElementById('auditProgressFill');
    const percentBadge = document.getElementById('auditPercentBadge');
    const stepLabel = document.getElementById('auditStepLabel');
    const statusMsg = document.getElementById('auditStatusMsg');

    if (progressFill) progressFill.style.width = `${status.progress}%`;
    if (percentBadge) percentBadge.innerText = `${status.progress}%`;
    if (stepLabel) stepLabel.innerText = `Krok ${status.step} z ${status.total_steps}: ${status.message.split('...')[0]}`;
    if (statusMsg) {
      if (status.is_running) {
        statusMsg.innerHTML = `<span class="audit-spinner"></span> ${escapeHtml(status.message)}`;
      } else {
        statusMsg.innerText = status.message;
      }
    }

    // Update checklist stages
    for (let i = 1; i <= 5; i++) {
      const item = document.getElementById(`stageItem${i}`);
      const badge = document.getElementById(`stageBadge${i}`);
      if (!item || !badge) continue;

      if (i < status.step || (!status.is_running && status.progress === 100)) {
        item.className = 'audit-stage-item completed';
        badge.className = 'stage-badge badge-done';
        badge.innerText = 'ZROBIONE ✔';
      } else if (i === status.step && status.is_running) {
        item.className = 'audit-stage-item running';
        badge.className = 'stage-badge badge-running';
        badge.innerText = 'W TRAKCIE...';
      } else {
        item.className = 'audit-stage-item';
        badge.className = 'stage-badge';
        badge.innerText = 'OCZEKUJE';
      }
    }

    // Finished
    if (!status.is_running && status.progress === 100) {
      if (auditPollTimer) {
        clearInterval(auditPollTimer);
        auditPollTimer = null;
      }
      isAuditRunning = false;

      const resultCard = document.getElementById('auditResultCard');
      const closeBtn = document.getElementById('auditModalCloseBtn');
      const dlBtn = document.getElementById('auditDownloadPdfBtn');

      if (resultCard) resultCard.classList.remove('hidden');
      if (closeBtn) closeBtn.classList.remove('hidden');

      const auditId = status.result_id || '';
      const downloadUrl = `/api/export/pdf/audit?id=${auditId}`;
      if (dlBtn) dlBtn.href = downloadUrl;

      // Auto trigger PDF download
      setTimeout(() => {
        const a = document.createElement('a');
        a.href = downloadUrl;
        a.setAttribute('download', '');
        document.body.appendChild(a);
        a.click();
        document.body.removeChild(a);
      }, 700);

      // Refresh data in background
      refreshAll();
    }
  } catch (err) {
    console.error('Błąd pobierania statusu audytu:', err);
  }
}

function openAuditHistoryModal() {
  openModal('modalAuditHistory');
  fetchAuditHistory(currentAuditRange || '24h');
}

async function fetchAuditHistory(range) {
  try {
    const res = await fetch(`/api/audit/history?limit=100&range=${range || '24h'}`);
    const runs = await res.json();
    renderAuditHistoryTable(runs);
  } catch (err) {
    console.error('Błąd pobierania historii audytów:', err);
  }
}

function renderAuditHistoryTable(runs) {
  const tbody = document.getElementById('auditHistoryTableBody');
  if (!tbody) return;

  if (!runs || runs.length === 0) {
    tbody.innerHTML = '<tr><td colspan="11" class="text-center text-muted" style="padding:2rem;">Brak zarejestrowanych cykli audytowych w wybranym okresie. Kliknij „PEŁNY AUDYT + PDF” aby wykonać pierwszy test.</td></tr>';
    document.getElementById('auditTotalRunsCount').innerText = '0';
    document.getElementById('auditAvgSpeed').innerText = '-- Mbps';
    document.getElementById('auditAvgSLA').innerText = '--%';
    document.getElementById('auditAvgPing').innerText = '-- ms';
    document.getElementById('auditAvgMOS').innerText = '--';
    return;
  }

  // Calculate aggregates
  let totalDl = 0, totalSla = 0, totalPing = 0, totalMos = 0;
  let countWithSpeed = 0;

  runs.forEach(r => {
    if (r.download_mbps > 0) {
      totalDl += r.download_mbps;
      totalSla += r.sla_realization_percent;
      countWithSpeed++;
    }
    totalPing += r.avg_ping_ms;
    totalMos += r.mos_score;
  });

  const avgDl = countWithSpeed > 0 ? (totalDl / countWithSpeed).toFixed(1) : '--';
  const avgSla = countWithSpeed > 0 ? (totalSla / countWithSpeed).toFixed(1) : '--';
  const avgPing = (totalPing / runs.length).toFixed(1);
  const avgMos = (totalMos / runs.length).toFixed(2);

  document.getElementById('auditTotalRunsCount').innerText = runs.length;
  document.getElementById('auditAvgSpeed').innerText = `${avgDl} Mbps`;
  document.getElementById('auditAvgSLA').innerText = `${avgSla}%`;
  document.getElementById('auditAvgPing').innerText = `${avgPing} ms`;
  document.getElementById('auditAvgMOS').innerText = avgMos;

  let html = '';
  runs.forEach(r => {
    const timeFormatted = formatTime(r.timestamp);
    const speedStr = `${r.download_mbps.toFixed(1)} / ${r.upload_mbps.toFixed(1)} Mbps`;
    const slaStr = `${r.sla_realization_percent.toFixed(1)}%`;
    const pingStr = `${r.avg_ping_ms.toFixed(1)} ms / ±${r.jitter_ms.toFixed(1)}ms`;
    const lossStr = `${r.packet_loss.toFixed(1)}%`;
    const mosStr = `${r.mos_score.toFixed(2)}`;

    let statusBadge = '<span class="status-badge badge-green">OPTYMALNE</span>';
    if (r.overall_status && r.overall_status.includes('AWAR')) {
      statusBadge = '<span class="status-badge badge-red">AWARIA</span>';
    } else if (r.overall_status && (r.overall_status.includes('DEGRAD') || r.overall_status.includes('POGORSZ'))) {
      statusBadge = '<span class="status-badge badge-amber">DEGRADACJA</span>';
    }

    let slaClass = r.sla_realization_percent >= 70 ? 'highlight-green' : 'highlight-red';

    html += `
      <tr>
        <td class="mono" style="white-space:nowrap;">${timeFormatted}</td>
        <td style="font-size:0.75rem; color:#94a3b8; white-space:nowrap;">${escapeHtml(r.reason || 'Zaplanowany cykl')}</td>
        <td class="mono" style="white-space:nowrap;">${speedStr}</td>
        <td class="mono ${slaClass}" style="white-space:nowrap;">${slaStr}</td>
        <td class="mono" style="white-space:nowrap;">${pingStr}</td>
        <td class="mono ${r.packet_loss > 0 ? 'highlight-red' : ''}" style="white-space:nowrap;">${lossStr}</td>
        <td class="mono highlight-purple" style="white-space:nowrap;" title="${escapeHtml(r.mos_quality || '')}">${mosStr}</td>
        <td style="white-space:nowrap;"><span class="grade-badge grade-${(r.bufferbloat_grade || 'b').toLowerCase().replace('+', 'plus')}">${r.bufferbloat_grade || 'B'}</span></td>
        <td style="font-size:0.75rem; white-space:nowrap;">${escapeHtml(r.fastest_dns || 'DNS')} (${(r.fastest_dns_ms || 0).toFixed(1)}ms)</td>
        <td style="white-space:nowrap;">${statusBadge}</td>
        <td style="text-align:center; white-space:nowrap;">
          <a href="/api/export/pdf/audit?id=${r.id}" class="btn-audit-pdf-icon" target="_blank" title="Pobierz ten audyt jako PDF">
            PDF 📥
          </a>
        </td>
      </tr>
    `;
  });

  tbody.innerHTML = html;
}

function exportHistoryPDF() {
  window.location.href = '/api/export/pdf/history';
}


// Check GitHub for newer NetProbe releases
async function checkAppUpdate() {
  try {
    const res = await fetch('/api/version/check');
    if (!res.ok) return;
    const data = await res.json();
    if (!data || !data.update_available || !data.latest_version) return;

    const latest = data.latest_version;
    const current = data.current_version || '';
    const releaseUrl = data.release_url || 'https://github.com/avn3r90/netprobe/releases';

    const badge = document.getElementById('updateAvailableBadge');
    if (badge) {
      badge.textContent = `🆕 v${latest}`;
      badge.href = releaseUrl;
      badge.title = `Dostępna nowa wersja v${latest} (obecna: v${current}) — kliknij, aby otworzyć GitHub`;
      badge.classList.remove('hidden');
    }

    const dismissKey = `netprobe_update_dismissed_${latest}`;
    if (sessionStorage.getItem(dismissKey) === '1') return;

    const popup = document.getElementById('updatePopup');
    const verEl = document.getElementById('updatePopupVersion');
    const detailEl = document.getElementById('updatePopupDetail');
    const linkEl = document.getElementById('updatePopupLink');
    const closeBtn = document.getElementById('updatePopupClose');

    if (verEl) verEl.textContent = `v${latest}`;
    if (detailEl) detailEl.textContent = `Obecna: v${current}`;
    if (linkEl) linkEl.href = releaseUrl;
    if (closeBtn && popup) {
      closeBtn.addEventListener('click', () => {
        popup.classList.add('hidden');
        try { sessionStorage.setItem(dismissKey, '1'); } catch (_) {}
      }, { once: true });
    }
    if (popup) popup.classList.remove('hidden');
  } catch (err) {
    console.warn('Version check skipped:', err);
  }
}

// Theme Switcher (Dark / Light / High Contrast / High Contrast Light)
const THEME_ORDER = ['dark', 'light', 'high-contrast', 'high-contrast-light'];

function initTheme() {
  let saved = 'dark';
  try {
    const raw = localStorage.getItem('netprobe_theme');
    if (THEME_ORDER.includes(raw)) saved = raw;
  } catch (_) {}
  applyTheme(saved, false);

  const btn = document.getElementById('themeToggleBtn');
  if (btn) {
    btn.addEventListener('click', () => {
      const current = document.documentElement.getAttribute('data-theme') || 'dark';
      const idx = THEME_ORDER.indexOf(current);
      const next = THEME_ORDER[(idx + 1) % THEME_ORDER.length];
      applyTheme(next, true);
    });
  }
}

function applyTheme(theme, persist) {
  const mode = THEME_ORDER.includes(theme) ? theme : 'dark';
  document.documentElement.setAttribute('data-theme', mode);
  if (document.body) {
    document.body.classList.toggle('light-theme', mode === 'light');
    document.body.classList.toggle('high-contrast-theme', mode === 'high-contrast');
    document.body.classList.toggle('high-contrast-light-theme', mode === 'high-contrast-light');
  }
  const btn = document.getElementById('themeToggleBtn');
  if (btn) {
    if (mode === 'dark') {
      btn.textContent = '☀️ JASNY';
      btn.title = 'Motyw: Ciemny — kliknij, aby włączyć Jasny';
    } else if (mode === 'light') {
      btn.textContent = '◐ KONTRAST';
      btn.title = 'Motyw: Jasny — kliknij, aby włączyć Wysoki kontrast (ciemny)';
    } else if (mode === 'high-contrast') {
      btn.textContent = '◑ JASNY KONTRAST';
      btn.title = 'Motyw: Wysoki kontrast (ciemny) — kliknij, aby włączyć Wysoki kontrast (jasny)';
    } else {
      btn.textContent = '🌙 CIEMNY';
      btn.title = 'Motyw: Wysoki kontrast (jasny) — kliknij, aby włączyć Ciemny';
    }
  }
  if (persist) {
    try { localStorage.setItem('netprobe_theme', mode); } catch (_) {}
  }
  updateChartsTheme(mode);
}

function updateChartsTheme(mode) {
  const isLight = mode === 'light';
  const isHC = mode === 'high-contrast';
  const isHCL = mode === 'high-contrast-light';
  const gridColorX = isHC ? 'rgba(255, 255, 255, 0.28)' : (isHCL ? 'rgba(0, 0, 0, 0.22)' : (isLight ? 'rgba(15, 23, 42, 0.06)' : 'rgba(255, 255, 255, 0.03)'));
  const gridColorY = isHC ? 'rgba(255, 255, 255, 0.35)' : (isHCL ? 'rgba(0, 0, 0, 0.28)' : (isLight ? 'rgba(15, 23, 42, 0.08)' : 'rgba(255, 255, 255, 0.04)'));
  const tickColor = isHC ? '#ffffff' : (isHCL ? '#000000' : (isLight ? '#475569' : '#808a9d'));
  const legendColor = isHC ? '#ffffff' : (isHCL ? '#000000' : (isLight ? '#1e293b' : '#e2e8f0'));

  if (typeof chartOptionsBase !== 'undefined' && chartOptionsBase.scales) {
    if (chartOptionsBase.scales.x) {
      chartOptionsBase.scales.x.grid.color = gridColorX;
      chartOptionsBase.scales.x.ticks.color = tickColor;
    }
    if (chartOptionsBase.scales.y) {
      chartOptionsBase.scales.y.grid.color = gridColorY;
      chartOptionsBase.scales.y.ticks.color = tickColor;
    }
  }

  if (typeof Chart !== 'undefined' && Chart.instances) {
    Object.values(Chart.instances).forEach(ch => {
      if (!ch || !ch.options) return;
      if (ch.options.scales) {
        if (ch.options.scales.x) {
          if (ch.options.scales.x.grid) ch.options.scales.x.grid.color = gridColorX;
          if (ch.options.scales.x.ticks) ch.options.scales.x.ticks.color = tickColor;
        }
        if (ch.options.scales.y) {
          if (ch.options.scales.y.grid) ch.options.scales.y.grid.color = gridColorY;
          if (ch.options.scales.y.ticks) ch.options.scales.y.ticks.color = tickColor;
        }
      }
      if (ch.options.plugins && ch.options.plugins.legend && ch.options.plugins.legend.labels) {
        ch.options.plugins.legend.labels.color = legendColor;
      }
      ch.update('none');
    });
  }
}
