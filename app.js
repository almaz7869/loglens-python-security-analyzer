(() => {
  const attackSample = `203.0.113.10 - - [02/Dec/2026:09:00:00 +0000] "GET / HTTP/1.1" 200 1932 "-" "Mozilla/5.0"
203.0.113.10 - - [02/Dec/2026:09:00:01 +0000] "POST /login HTTP/1.1" 401 214 "-" "Mozilla/5.0"
203.0.113.10 - - [02/Dec/2026:09:00:03 +0000] "POST /login HTTP/1.1" 401 214 "-" "Mozilla/5.0"
203.0.113.10 - - [02/Dec/2026:09:00:05 +0000] "POST /login HTTP/1.1" 403 214 "-" "Mozilla/5.0"
203.0.113.10 - - [02/Dec/2026:09:00:07 +0000] "POST /login HTTP/1.1" 401 214 "-" "Mozilla/5.0"
203.0.113.10 - - [02/Dec/2026:09:00:09 +0000] "POST /login HTTP/1.1" 401 214 "-" "Mozilla/5.0"
198.51.100.24 - - [02/Dec/2026:09:01:00 +0000] "GET /products HTTP/1.1" 200 7220 "-" "Mozilla/5.0"
198.51.100.24 - - [02/Dec/2026:09:01:03 +0000] "GET /assets/site.css HTTP/1.1" 200 1084 "-" "Mozilla/5.0"
192.0.2.77 - - [02/Dec/2026:09:02:10 +0000] "GET /../../etc/passwd HTTP/1.1" 400 91 "-" "curl/8.1"
192.0.2.77 - - [02/Dec/2026:09:02:13 +0000] "GET /.env HTTP/1.1" 404 91 "-" "curl/8.1"
192.0.2.77 - - [02/Dec/2026:09:02:16 +0000] "GET /wp-admin HTTP/1.1" 404 91 "-" "curl/8.1"
192.0.2.77 - - [02/Dec/2026:09:02:19 +0000] "GET /wp-login.php HTTP/1.1" 404 91 "-" "curl/8.1"
192.0.2.77 - - [02/Dec/2026:09:02:22 +0000] "GET /admin.php HTTP/1.1" 404 91 "-" "curl/8.1"
198.51.100.51 - - [02/Dec/2026:09:03:00 +0000] "GET /api/orders HTTP/1.1" 500 312 "-" "Mozilla/5.0"
198.51.100.51 - - [02/Dec/2026:09:03:02 +0000] "GET /api/orders HTTP/1.1" 503 312 "-" "Mozilla/5.0"
198.51.100.51 - - [02/Dec/2026:09:03:03 +0000] "GET /api/orders HTTP/1.1" 502 312 "-" "Mozilla/5.0"
198.51.100.51 - - [02/Dec/2026:09:03:04 +0000] "GET /api/orders HTTP/1.1" 500 312 "-" "Mozilla/5.0"
198.51.100.51 - - [02/Dec/2026:09:03:05 +0000] "GET /api/orders HTTP/1.1" 500 312 "-" "Mozilla/5.0"`;
  const cleanSample = `198.51.100.20 - - [02/Dec/2026:09:00:00 +0000] "GET / HTTP/1.1" 200 1932 "-" "Mozilla/5.0"
198.51.100.21 - - [02/Dec/2026:09:00:04 +0000] "GET /products HTTP/1.1" 200 7220 "-" "Mozilla/5.0"
198.51.100.22 - - [02/Dec/2026:09:00:08 +0000] "GET /assets/site.css HTTP/1.1" 200 1084 "-" "Mozilla/5.0"
198.51.100.20 - - [02/Dec/2026:09:00:12 +0000] "GET /products?page=2 HTTP/1.1" 200 6901 "-" "Mozilla/5.0"
198.51.100.23 - - [02/Dec/2026:09:00:16 +0000] "GET /favicon.ico HTTP/1.1" 304 0 "-" "Mozilla/5.0"
198.51.100.21 - - [02/Dec/2026:09:00:20 +0000] "POST /cart HTTP/1.1" 201 88 "-" "Mozilla/5.0"
198.51.100.24 - - [02/Dec/2026:09:00:24 +0000] "GET /help HTTP/1.1" 200 1820 "-" "Mozilla/5.0"`;
  const $ = (s) => document.querySelector(s);
  let pyodidePromise = null, latestReport = null;
  const input = $('#log-input');
  function setSample(which) { input.value = which === 'clean' ? cleanSample : attackSample; $('#input-meta').textContent = which === 'clean' ? 'Normal traffic sample · Apache Combined' : 'Suspicious activity sample · Apache Combined'; }
  function severityClass(sev) { return sev.toLowerCase(); }
  function render(report) {
    latestReport = report;
    $('#metric-parsed').textContent = report.parsed.toLocaleString();
    $('#metric-lines').textContent = `${report.malformed} malformed · ${report.total_lines} total lines`;
    $('#metric-ips').textContent = report.unique_ips.toLocaleString();
    $('#metric-findings').textContent = report.findings.length.toLocaleString();
    const critical = report.findings.filter(f => f.severity === 'CRITICAL').length;
    $('#metric-critical').textContent = critical ? `${critical} critical issue${critical===1?'':'s'} to review` : 'No critical probes found';
    $('#metric-errors').textContent = report.server_errors.toLocaleString();
    $('#bytes-summary').textContent = `${report.total_bytes.toLocaleString()} response bytes · ${Object.entries(report.status_counts).map(([code,count])=>`${code}: ${count}`).join('  ') || 'No status codes'}`;
    $('#findings-list').innerHTML = report.findings.length ? report.findings.map(f=>`<article class="finding ${severityClass(f.severity)}"><div><span class="severity ${severityClass(f.severity)}">${f.severity}</span><span class="source-ip">${f.ip}</span></div><h3>${escapeHtml(f.title)}</h3><p>${escapeHtml(f.detail)}</p></article>`).join('') : '<div class="empty positive"><span>✓</span><b>No detections in this sample</b><small>All parsed requests stayed below the current rule thresholds.</small></div>';
    $('#traffic-body').innerHTML = report.rows.length ? report.rows.map(r=>`<tr><td>${escapeHtml(r.ip)}</td><td>${escapeHtml(r.method)}</td><td class="path-cell">${escapeHtml(r.path)}</td><td><span class="http-status ${r.status>=500?'bad':r.status>=400?'warn':r.status>=300?'redirect':'ok'}">${r.status}</span></td><td>${escapeHtml(r.timestamp.replace('T',' ').replace('+00:00','Z'))}</td></tr>`).join('') : '<tr><td colspan="5" class="table-empty">No valid Apache log lines found</td></tr>';
    $('#export-button').disabled = false;
  }
  function escapeHtml(value) { const div=document.createElement('div');div.textContent=String(value);return div.innerHTML; }
  async function getPython() {
    if (!pyodidePromise) pyodidePromise=(async()=>{
      $('#analysis-status').textContent='● LOADING PYTHON';
      if (typeof loadPyodide !== 'function') throw new Error('Could not load Python runtime. Check the network connection and reload the page.');
      const py=await loadPyodide({indexURL:'https://cdn.jsdelivr.net/pyodide/v314.0.8/full/'});
      const response=await fetch(new URL('analyzer.py',document.baseURI));
      if(!response.ok)throw new Error('Could not load analyzer.py from this site.');
      const source=await response.text();
      py.FS.writeFile('/analyzer.py',source);
      await py.runPythonAsync("import sys; sys.path.insert(0, '/')\nimport analyzer");
      return py;
    })();
    return pyodidePromise;
  }
  async function analyze() {
    const button=$('#analyze-button');button.disabled=true;button.textContent='Starting Python…';$('#analysis-status').textContent='● ANALYZING';
    try {
      const py=await getPython();py.globals.set('log_text',input.value);
      const reportJson=await py.runPythonAsync('import json\njson.dumps(analyzer.analyze_text(log_text))');
      render(JSON.parse(reportJson));$('#analysis-status').textContent=`● COMPLETE · PYTHON ${py.version}`;
    } catch(error) {
      $('#analysis-status').textContent='● ERROR';$('#findings-list').innerHTML=`<div class="error-state"><b>Python analysis could not start</b><small>${escapeHtml(error.message||error)}</small></div>`;
    } finally {button.disabled=false;button.innerHTML='<span>⌕</span> Analyze with Python';}
  }
  $('#sample-select').addEventListener('change',e=>setSample(e.target.value));
  $('#analyze-button').addEventListener('click',analyze);
  $('#file-input').addEventListener('change',async e=>{const file=e.target.files?.[0];if(!file)return;input.value=await file.text();$('#input-meta').textContent=`${file.name} · loaded locally · ${input.value.split(/\r?\n/).filter(Boolean).length} lines`;e.target.value='';});
  $('#export-button').addEventListener('click',()=>{if(!latestReport)return;const link=document.createElement('a');link.href=URL.createObjectURL(new Blob([JSON.stringify(latestReport,null,2)],{type:'application/json'}));link.download='loglens-analysis.json';link.click();setTimeout(()=>URL.revokeObjectURL(link.href),1000);});
  $('#about-button').addEventListener('click',()=>$('#about-dialog').showModal());$('#about-dialog').querySelector('.close').addEventListener('click',()=>$('#about-dialog').close());
  setSample('attack');
})();
