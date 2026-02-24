DASHBOARD_HTML = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>Anthropic Proxy &mdash; Live Dashboard</title>
<script src="https://cdn.jsdelivr.net/npm/chart.js@4/dist/chart.umd.min.js"></script>
<style>
  *, *::before, *::after { box-sizing: border-box; margin: 0; padding: 0; }

  body {
    background: #0d1117;
    color: #e6edf3;
    font-family: system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif;
    font-size: 14px;
    line-height: 1.5;
    padding: 16px;
    min-height: 100vh;
  }

  #alert-banner {
    display: none;
    position: fixed;
    top: 0;
    left: 0;
    right: 0;
    z-index: 100;
    background: #da3633;
    color: #fff;
    padding: 10px 20px;
    font-size: 13px;
    font-weight: 600;
    text-align: center;
    letter-spacing: 0.02em;
  }

  #alert-banner.visible { display: block; }

  .page-header {
    display: flex;
    align-items: center;
    justify-content: space-between;
    margin-bottom: 20px;
    padding-top: 4px;
  }

  .page-header h1 {
    font-size: 18px;
    font-weight: 600;
    color: #e6edf3;
  }

  #conn-status {
    font-size: 12px;
    color: #8b949e;
    display: flex;
    align-items: center;
    gap: 6px;
  }

  #conn-dot {
    width: 8px;
    height: 8px;
    border-radius: 50%;
    background: #3fb950;
    display: inline-block;
  }

  #conn-dot.error { background: #f85149; }
  #conn-dot.connecting { background: #d29922; }

  .grid-4 {
    display: grid;
    grid-template-columns: repeat(4, 1fr);
    gap: 12px;
    margin-bottom: 12px;
  }

  .grid-1 {
    display: grid;
    grid-template-columns: 1fr;
    gap: 12px;
    margin-bottom: 12px;
  }

  .card {
    background: #161b22;
    border: 1px solid #30363d;
    border-radius: 8px;
    padding: 16px;
  }

  .card-label {
    font-size: 11px;
    font-weight: 600;
    text-transform: uppercase;
    letter-spacing: 0.08em;
    color: #8b949e;
    margin-bottom: 8px;
  }

  .card-value {
    font-size: 32px;
    font-weight: 700;
    line-height: 1;
    color: #e6edf3;
    transition: color 0.3s;
  }

  .card-value.red   { color: #f85149; }
  .card-value.yellow { color: #d29922; }

  .chart-card {
    background: #161b22;
    border: 1px solid #30363d;
    border-radius: 8px;
    padding: 16px;
  }

  .chart-card .card-label {
    margin-bottom: 12px;
  }

  .chart-wrapper {
    position: relative;
    height: 120px;
  }

  .table-card {
    background: #161b22;
    border: 1px solid #30363d;
    border-radius: 8px;
    padding: 16px;
    overflow-x: auto;
  }

  .table-card .card-label {
    margin-bottom: 12px;
  }

  table {
    width: 100%;
    border-collapse: collapse;
    font-size: 13px;
  }

  table th {
    text-align: left;
    color: #8b949e;
    font-weight: 600;
    padding: 4px 8px;
    border-bottom: 1px solid #30363d;
  }

  table td {
    padding: 6px 8px;
    border-bottom: 1px solid #21262d;
    font-variant-numeric: tabular-nums;
  }

  table tr:last-child td { border-bottom: none; }

  .code-2xx { color: #3fb950; }
  .code-4xx { color: #d29922; }
  .code-5xx { color: #f85149; }
  .code-other { color: #8b949e; }

  #no-data-row td {
    color: #8b949e;
    text-align: center;
    padding: 12px 8px;
  }

  @media (max-width: 700px) {
    .grid-4 {
      grid-template-columns: repeat(2, 1fr);
    }
  }

  @media (max-width: 400px) {
    .grid-4 {
      grid-template-columns: 1fr;
    }
  }
</style>
</head>
<body>

<div id="alert-banner"></div>

<div class="page-header">
  <h1>Anthropic Proxy &mdash; Live Dashboard</h1>
  <div id="conn-status">
    <span id="conn-dot" class="connecting"></span>
    <span id="conn-text">Connecting&hellip;</span>
  </div>
</div>

<div class="grid-4">
  <div class="card">
    <div class="card-label">Req / s</div>
    <div class="card-value" id="val-rps">&#8212;</div>
  </div>
  <div class="card">
    <div class="card-label">Error Rate</div>
    <div class="card-value" id="val-error-rate">&#8212;</div>
  </div>
  <div class="card">
    <div class="card-label">Active Requests</div>
    <div class="card-value" id="val-active">&#8212;</div>
  </div>
  <div class="card">
    <div class="card-label">Uptime</div>
    <div class="card-value" id="val-uptime">&#8212;</div>
  </div>
</div>

<div class="grid-4">
  <div class="card">
    <div class="card-label">Data In</div>
    <div class="card-value" id="val-bytes-in">&#8212;</div>
  </div>
  <div class="card">
    <div class="card-label">Data Out</div>
    <div class="card-value" id="val-bytes-out">&#8212;</div>
  </div>
  <div class="card">
    <div class="card-label">Input Tokens</div>
    <div class="card-value" id="val-tokens-in">&#8212;</div>
  </div>
  <div class="card">
    <div class="card-label">Output Tokens</div>
    <div class="card-value" id="val-tokens-out">&#8212;</div>
  </div>
</div>

<div class="grid-1">
  <div class="chart-card">
    <div class="card-label">Requests / s &mdash; last 60 samples</div>
    <div class="chart-wrapper">
      <canvas id="rps-chart"></canvas>
    </div>
  </div>
</div>

<div class="grid-1">
  <div class="chart-card">
    <div class="card-label">Tokens / s (output) &mdash; last 60 samples</div>
    <div class="chart-wrapper">
      <canvas id="tok-chart"></canvas>
    </div>
  </div>
</div>

<div class="grid-1">
  <div class="table-card">
    <div class="card-label">Status Code Breakdown</div>
    <table>
      <thead>
        <tr>
          <th>Status Code</th>
          <th>Count</th>
        </tr>
      </thead>
      <tbody id="status-table-body">
        <tr id="no-data-row"><td colspan="2">No data yet</td></tr>
      </tbody>
    </table>
  </div>
</div>

<script>
(function () {
  // ---- Chart setup ----
  const MAX_POINTS = 60;
  const rpsHistory = new Array(MAX_POINTS).fill(null);
  const tokHistory = new Array(MAX_POINTS).fill(null);

  function makeChart(canvasId, color) {
    const ctx = document.getElementById(canvasId).getContext('2d');
    const history = canvasId === 'rps-chart' ? rpsHistory : tokHistory;
    return new Chart(ctx, {
      type: 'line',
      data: {
        labels: history.map(() => ''),
        datasets: [{
          data: history.slice(),
          borderColor: color,
          backgroundColor: color.replace(')', ', 0.08)').replace('rgb', 'rgba'),
          borderWidth: 2,
          pointRadius: 0,
          fill: true,
          tension: 0.3,
          spanGaps: false,
        }]
      },
      options: {
        animation: false,
        responsive: true,
        maintainAspectRatio: false,
        plugins: { legend: { display: false }, tooltip: { enabled: false } },
        scales: {
          x: {
            display: false,
            grid: { display: false },
          },
          y: {
            display: true,
            min: 0,
            ticks: {
              color: '#8b949e',
              font: { size: 11 },
              maxTicksLimit: 4,
            },
            grid: { color: '#21262d', drawBorder: false },
            border: { display: false },
          }
        }
      }
    });
  }

  const chart = makeChart('rps-chart', 'rgb(56, 139, 253)');
  const tokChart = makeChart('tok-chart', 'rgb(63, 185, 80)');

  // ---- SSE state ----
  let lastCount = null;
  let lastTime = null;
  let lastOutputTokens = null;

  // ---- Helpers ----
  function formatUptime(seconds) {
    const s = Math.floor(seconds);
    if (s < 60) return s + 's';
    if (s < 3600) return Math.floor(s / 60) + 'm ' + (s % 60) + 's';
    const h = Math.floor(s / 3600);
    const m = Math.floor((s % 3600) / 60);
    return h + 'h ' + m + 'm';
  }

  function formatBytes(n) {
    if (n >= 1073741824) return (n / 1073741824).toFixed(1) + ' GB';
    if (n >= 1048576) return (n / 1048576).toFixed(1) + ' MB';
    if (n >= 1024) return (n / 1024).toFixed(1) + ' KB';
    return n + ' B';
  }

  function formatNum(n) {
    return n.toLocaleString();
  }

  function statusClass(code) {
    const n = parseInt(code, 10);
    if (n >= 200 && n < 300) return 'code-2xx';
    if (n >= 400 && n < 500) return 'code-4xx';
    if (n >= 500) return 'code-5xx';
    return 'code-other';
  }

  function setConnState(state) {
    const dot = document.getElementById('conn-dot');
    const txt = document.getElementById('conn-text');
    dot.className = '';
    if (state === 'ok') {
      dot.classList.add();  // reset
      dot.style.background = '#3fb950';
      txt.textContent = 'Live';
    } else if (state === 'error') {
      dot.style.background = '#f85149';
      txt.textContent = 'Disconnected — retrying\u2026';
    } else {
      dot.style.background = '#d29922';
      txt.textContent = 'Connecting\u2026';
    }
  }

  function updateAlertBanner(d, rps) {
    const banner = document.getElementById('alert-banner');
    const alerts = [];
    if (d.error_rate > 0.1) {
      alerts.push('High error rate: ' + (d.error_rate * 100).toFixed(1) + '%');
    }
    if (d.active_requests > 10) {
      alerts.push('High active requests: ' + d.active_requests);
    }
    if (alerts.length > 0) {
      banner.textContent = '\u26a0\ufe0f  ' + alerts.join('  \u2022  ');
      banner.classList.add('visible');
    } else {
      banner.classList.remove('visible');
      banner.textContent = '';
    }
  }

  function updateStatusTable(statusCodes) {
    const tbody = document.getElementById('status-table-body');
    const codes = Object.keys(statusCodes).sort();
    if (codes.length === 0) {
      tbody.innerHTML = '<tr id="no-data-row"><td colspan="2">No data yet</td></tr>';
      return;
    }
    tbody.innerHTML = codes.map(code => {
      const cls = statusClass(code);
      return '<tr><td class="' + cls + '">' + code + '</td><td>' + statusCodes[code] + '</td></tr>';
    }).join('');
  }

  function updateChart(rps) {
    rpsHistory.shift();
    rpsHistory.push(rps);
    chart.data.datasets[0].data = rpsHistory.slice();
    chart.update('none');
  }

  function updateTokChart(tps) {
    tokHistory.shift();
    tokHistory.push(tps);
    tokChart.data.datasets[0].data = tokHistory.slice();
    tokChart.update('none');
  }

  // ---- SSE connection ----
  function connect() {
    setConnState('connecting');
    const evtSource = new EventSource('/metrics/stream');

    evtSource.onopen = function () {
      setConnState('ok');
    };

    evtSource.onmessage = function (event) {
      let d;
      try {
        d = JSON.parse(event.data);
      } catch (e) {
        return;
      }

      setConnState('ok');

      const now = performance.now() / 1000;
      let rps = 0;
      let tps = 0;
      if (lastCount !== null && lastTime !== null) {
        const dt = now - lastTime;
        rps = dt > 0 ? Math.max(0, (d.request_count - lastCount) / dt) : 0;
        if (lastOutputTokens !== null) {
          tps = dt > 0 ? Math.max(0, (d.output_tokens_total - lastOutputTokens) / dt) : 0;
        }
      }
      lastCount = d.request_count;
      lastTime = now;
      lastOutputTokens = d.output_tokens_total;

      // Stat cards
      document.getElementById('val-rps').textContent = rps.toFixed(2);

      const errorPct = (d.error_rate * 100).toFixed(1) + '%';
      const errorEl = document.getElementById('val-error-rate');
      errorEl.textContent = errorPct;
      errorEl.className = 'card-value' + (d.error_rate > 0.05 ? ' red' : '');

      const activeEl = document.getElementById('val-active');
      activeEl.textContent = d.active_requests !== undefined ? d.active_requests : '0';
      activeEl.className = 'card-value' + ((d.active_requests || 0) > 5 ? ' yellow' : '');

      document.getElementById('val-uptime').textContent = formatUptime(d.uptime_seconds);

      // Bytes and token stat cards
      document.getElementById('val-bytes-in').textContent = formatBytes(d.request_bytes_total || 0);
      document.getElementById('val-bytes-out').textContent = formatBytes(d.response_bytes_total || 0);
      document.getElementById('val-tokens-in').textContent = formatNum(d.input_tokens_total || 0);
      document.getElementById('val-tokens-out').textContent = formatNum(d.output_tokens_total || 0);

      // Charts
      updateChart(rps);
      updateTokChart(tps);

      // Status table
      updateStatusTable(d.status_codes || {});

      // Alert banner
      updateAlertBanner(d, rps);
    };

    evtSource.onerror = function () {
      setConnState('error');
      // Browser will automatically retry EventSource connection
    };
  }

  connect();
})();
</script>
</body>
</html>
"""
