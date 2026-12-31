"""Local web application for uploading Palo Alto PAN-OS XML configs and downloading PDF audit reports."""

from __future__ import annotations

import argparse
import html
import json
import re
import sys
import uuid
import urllib.request
import urllib.error
from datetime import datetime
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import unquote

APP_DIR = Path(__file__).resolve().parent
if str(APP_DIR) not in sys.path:
    sys.path.insert(0, str(APP_DIR))

from palo_auditor import audit_panos_xml
from report_generator import (
    generate_pdf_from_html,
    render_html,
    render_markdown,
    render_switch_html,
    render_switch_markdown,
)
from switch_auditor import audit_switch_config

REPORTS_DIR = APP_DIR / "generated_reports"
REPORTS_DIR.mkdir(parents=True, exist_ok=True)

JOBS: dict[str, dict[str, Any]] = {}


def _safe_stem(name: str) -> str:
    stem = Path(name).stem or "firewall"
    cleaned = re.sub(r"[^A-Za-z0-9._-]+", "_", stem).strip("._-")
    return cleaned or "firewall"


INDEX_HTML = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8"/>
<meta name="viewport" content="width=device-width, initial-scale=1"/>
<title>Network &amp; Firewall Audit Studio</title>
<style>
  :root {
    --bg: #0b1120;
    --card: #111827;
    --card2: #1e293b;
    --border: #293548;
    --text: #f1f5f9;
    --muted: #94a3b8;
    --accent: #3b82f6;
    --accent-hover: #2563eb;
    --crit: #ef4444;
    --high: #f97316;
    --med: #eab308;
    --low: #38bdf8;
    --ok: #22c55e;
  }
  * { box-sizing: border-box; }
  body {
    margin: 0;
    font-family: 'Segoe UI', -apple-system, BlinkMacSystemFont, sans-serif;
    background: radial-gradient(circle at top right, #172554 0%, var(--bg) 48%);
    color: var(--text);
    min-height: 100vh;
  }
  .container {
    max-width: 1120px;
    margin: 0 auto;
    padding: 32px 20px 64px;
  }
  header {
    display: flex;
    justify-content: space-between;
    align-items: center;
    flex-wrap: wrap;
    gap: 12px;
    margin-bottom: 26px;
  }
  .brand h1 {
    margin: 0;
    font-size: 24px;
    letter-spacing: -0.3px;
  }
  .brand p {
    margin: 4px 0 0;
    color: var(--muted);
    font-size: 14px;
  }
  .pill {
    background: rgba(59,130,246,0.15);
    border: 1px solid rgba(59,130,246,0.35);
    color: #93c5fd;
    padding: 6px 12px;
    border-radius: 999px;
    font-size: 12px;
    font-weight: 600;
  }
  .dropzone {
    background: rgba(17, 24, 39, 0.85);
    border: 2px dashed #3b82f6;
    border-radius: 14px;
    padding: 38px 24px;
    text-align: center;
    cursor: pointer;
    transition: all 0.2s ease;
    margin-bottom: 24px;
  }
  .dropzone:hover, .dropzone.dragover {
    background: rgba(30, 58, 138, 0.25);
    border-color: #60a5fa;
    transform: translateY(-1px);
  }
  .dropzone h2 {
    margin: 0 0 8px;
    font-size: 18px;
  }
  .dropzone p {
    margin: 0 0 16px;
    color: var(--muted);
    font-size: 13.5px;
  }
  .btn {
    display: inline-flex;
    align-items: center;
    gap: 7px;
    background: var(--accent);
    color: #fff;
    border: none;
    padding: 10px 18px;
    border-radius: 8px;
    font-size: 13.5px;
    font-weight: 600;
    cursor: pointer;
    text-decoration: none;
    transition: background 0.15s ease;
  }
  .btn:hover { background: var(--accent-hover); }
  .btn-secondary {
    background: var(--card2);
    border: 1px solid var(--border);
    color: var(--text);
  }
  .btn-secondary:hover { background: #334155; }
  .btn-sm { padding: 7px 12px; font-size: 12.5px; }
  .status-bar {
    display: none;
    background: var(--card);
    border: 1px solid var(--border);
    border-radius: 10px;
    padding: 14px 18px;
    margin-bottom: 20px;
    align-items: center;
    gap: 12px;
  }
  .status-bar.show { display: flex; }
  .spinner {
    width: 18px;
    height: 18px;
    border: 2.5px solid #334155;
    border-top-color: #60a5fa;
    border-radius: 50%;
    animation: spin 0.8s linear infinite;
  }
  @keyframes spin { to { transform: rotate(360deg); } }
  .error-box {
    display: none;
    background: rgba(220, 38, 38, 0.15);
    border: 1px solid rgba(239, 68, 68, 0.5);
    color: #fecaca;
    border-radius: 10px;
    padding: 12px 16px;
    margin-bottom: 18px;
    font-size: 13.5px;
  }
  .error-box.show { display: block; }
  .results-list {
    display: flex;
    flex-direction: column;
    gap: 16px;
  }
  .report-card {
    background: var(--card);
    border: 1px solid var(--border);
    border-radius: 12px;
    padding: 20px;
    box-shadow: 0 8px 24px rgba(0,0,0,0.25);
  }
  .card-top {
    display: flex;
    justify-content: space-between;
    align-items: flex-start;
    flex-wrap: wrap;
    gap: 14px;
    margin-bottom: 14px;
  }
  .card-title h3 {
    margin: 0 0 4px;
    font-size: 17px;
  }
  .card-meta {
    color: var(--muted);
    font-size: 12.5px;
  }
  .actions {
    display: flex;
    flex-wrap: wrap;
    gap: 8px;
  }
  .sev-row {
    display: flex;
    flex-wrap: wrap;
    gap: 10px;
    margin-bottom: 14px;
  }
  .sev-box {
    background: var(--card2);
    border: 1px solid var(--border);
    border-radius: 8px;
    padding: 8px 14px;
    min-width: 105px;
  }
  .sev-box .lbl { font-size: 11px; color: var(--muted); text-transform: uppercase; }
  .sev-box .val { font-size: 20px; font-weight: 700; margin-top: 2px; }
  .val.crit { color: var(--crit); }
  .val.high { color: var(--high); }
  .val.med  { color: var(--med); }
  .val.low  { color: var(--low); }
  .findings-preview {
    background: rgba(15, 23, 42, 0.7);
    border: 1px solid var(--border);
    border-radius: 8px;
    padding: 12px 14px;
  }
  .findings-preview h4 {
    margin: 0 0 8px;
    font-size: 12.5px;
    color: var(--muted);
    text-transform: uppercase;
    letter-spacing: 0.6px;
  }
  .findings-preview ul {
    margin: 0;
    padding-left: 18px;
    font-size: 13px;
  }
  .findings-preview li { margin-bottom: 4px; }
  .badge {
    display: inline-block;
    font-size: 10.5px;
    font-weight: 700;
    padding: 1px 6px;
    border-radius: 4px;
    margin-right: 6px;
    color: #fff;
  }
  .b-Critical { background: #dc2626; }
  .b-High { background: #ea580c; }
  .b-Medium { background: #ca8a04; }
  .b-Low { background: #2563eb; }
  /* Side Chat Panel */
  .app-shell {
    display: flex;
    min-height: 100vh;
  }
  .main-pane {
    flex: 1;
    min-width: 0;
  }
  .chat-pane {
    width: 390px;
    background: #0f172a;
    border-left: 1px solid var(--border);
    display: flex;
    flex-direction: column;
    height: 100vh;
    position: sticky;
    top: 0;
  }
  .chat-header {
    padding: 14px 16px;
    border-bottom: 1px solid var(--border);
    background: var(--card);
  }
  .chat-header h3 { margin: 0 0 8px; font-size: 15px; }
  .chat-controls {
    display: flex;
    gap: 8px;
  }
  .chat-controls select, .chat-controls input {
    background: var(--bg);
    color: var(--text);
    border: 1px solid var(--border);
    border-radius: 6px;
    padding: 6px 8px;
    font-size: 12px;
  }
  .chat-controls select { flex: 1; min-width: 0; }
  .chat-controls input { width: 105px; }
  .chat-messages {
    flex: 1;
    overflow-y: auto;
    padding: 14px;
    display: flex;
    flex-direction: column;
    gap: 10px;
    font-size: 13px;
    line-height: 1.45;
  }
  .chat-msg {
    padding: 9px 12px;
    border-radius: 10px;
    max-width: 92%;
    white-space: pre-wrap;
    word-break: break-word;
  }
  .chat-msg.user {
    align-self: flex-end;
    background: #1d4ed8;
    color: #fff;
  }
  .chat-msg.assistant {
    align-self: flex-start;
    background: var(--card2);
    border: 1px solid var(--border);
    color: var(--text);
  }
  .chat-input-bar {
    padding: 12px;
    border-top: 1px solid var(--border);
    background: var(--card);
    display: flex;
    gap: 8px;
  }
  .chat-input-bar textarea {
    flex: 1;
    background: var(--bg);
    color: var(--text);
    border: 1px solid var(--border);
    border-radius: 8px;
    padding: 8px 10px;
    color: var(--text);
    font-family: inherit;
    font-size: 13px;
    resize: none;
    height: 44px;
  }
  @media (max-width: 980px) {
    .app-shell { flex-direction: column; }
    .chat-pane { width: 100%; height: 460px; position: static; border-left: none; border-top: 1px solid var(--border); }
  }
</style>
</head>
<body>
<div class="app-shell">
<div class="main-pane">
<div class="container">
  <header>
    <div class="brand">
      <h1>Network &amp; Firewall Audit Studio</h1>
      <p>Upload Palo Alto PAN-OS XML firewall configs or network switch configs (FortiSwitch, Cisco, Arista, Aruba/HP, Juniper) to download detailed PDF audit reports.</p>
    </div>
    <span class="pill">Firewall XML &amp; Switch Config &rarr; PDF</span>
  </header>

  <div id="dropzone" class="dropzone">
    <h2>Drop Firewall XML or Switch Config(s) Here</h2>
    <p>Auto-detects Palo Alto PAN-OS XML &bull; FortiSwitch / FortiGate Switch &bull; Cisco IOS / IOS-XE / NX-OS &bull; Arista EOS &bull; Aruba / HP (.xml, .cfg, .conf, .txt, .log)</p>
    <button type="button" class="btn" id="browseBtn">Select Config File(s)</button>
    <div style="margin-top:12px;">
      <input type="password" id="cfgPassword" placeholder="Optional backup password (for encrypted #FGBK .conf)" style="background:#0f172a;color:#f1f5f9;border:1px solid #334155;border-radius:6px;padding:7px 12px;width:320px;font-size:12.5px;" />
    </div>
    <input type="file" id="fileInput" accept=".xml,.cfg,.conf,.txt,.log,text/xml,text/plain,*" multiple hidden />
  </div>

  <div id="statusBar" class="status-bar">
    <div class="spinner"></div>
    <div id="statusText">Analyzing configuration and rendering PDF...</div>
  </div>

  <div id="errorBox" class="error-box"></div>

  <div id="resultsList" class="results-list"></div>
</div>
</div>
<aside class="chat-pane">
  <div class="chat-header">
    <h3>Local AI Config Chat (Ollama)</h3>
    <div class="chat-controls">
      <select id="chatJobSelect"><option value="">No config selected</option></select>
      <input type="text" id="chatModel" value="qwen3:8b" title="Ollama model name" />
    </div>
  </div>
  <div id="chatMessages" class="chat-messages">
    <div class="chat-msg assistant">Upload or select a config file, then ask questions about it using your local Ollama model (qwen3:8b).</div>
  </div>
  <div class="chat-input-bar">
    <textarea id="chatInput" placeholder="Ask about this config..."></textarea>
    <button type="button" class="btn btn-sm" id="chatSendBtn">Send</button>
  </div>
</aside>
</div>

<script>
const dropzone = document.getElementById('dropzone');
const fileInput = document.getElementById('fileInput');
const browseBtn = document.getElementById('browseBtn');
const statusBar = document.getElementById('statusBar');
const statusText = document.getElementById('statusText');
const errorBox = document.getElementById('errorBox');
const resultsList = document.getElementById('resultsList');

browseBtn.addEventListener('click', (e) => { e.stopPropagation(); fileInput.click(); });
dropzone.addEventListener('click', () => fileInput.click());
fileInput.addEventListener('change', () => {
  if (fileInput.files.length) handleFiles(fileInput.files);
  fileInput.value = '';
});

dropzone.addEventListener('dragover', (e) => { e.preventDefault(); dropzone.classList.add('dragover'); });
dropzone.addEventListener('dragleave', () => dropzone.classList.remove('dragover'));
dropzone.addEventListener('drop', (e) => {
  e.preventDefault();
  dropzone.classList.remove('dragover');
  if (e.dataTransfer.files.length) handleFiles(e.dataTransfer.files);
});

async function handleFiles(fileList) {
  errorBox.classList.remove('show');
  for (const file of fileList) {
    statusBar.classList.add('show');
    statusText.textContent = `Auditing ${file.name} and generating PDF report...`;
    try {
      const buf = await file.arrayBuffer();
      const pw = document.getElementById('cfgPassword').value || '';
      const resp = await fetch('/api/audit', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/octet-stream',
          'X-Filename': encodeURIComponent(file.name),
          'X-Config-Password': encodeURIComponent(pw),
        },
        body: buf,
      });
      const data = await resp.json();
      if (!resp.ok) throw new Error(data.error || `HTTP ${resp.status}`);
      prependReportCard(data);
    } catch (err) {
      errorBox.textContent = `Error processing ${file.name}: ${err.message}`;
      errorBox.classList.add('show');
    }
  }
  statusBar.classList.remove('show');
}

function esc(s) {
  return String(s ?? '').replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
}

function prependReportCard(d) {
  const card = document.createElement('div');
  card.className = 'report-card';
  const topFindingsHtml = (d.top_findings || []).map(f =>
    `<li><span class="badge b-${esc(f.severity)}">${esc(f.severity.toUpperCase())}</span><strong>[${esc(f.fid)}]</strong> ${esc(f.title)}</li>`
  ).join('');
  const kindBadge = d.device_kind === 'switch'
    ? '<span class="badge" style="background:#0f766e;">SWITCH</span>'
    : '<span class="badge" style="background:#1d4ed8;">FIREWALL</span>';
  card.innerHTML = `
    <div class="card-top">
      <div class="card-title">
        <h3>${kindBadge}${esc(d.hostname)} <span style="color:#94a3b8;font-weight:400;font-size:14px;">(${esc(d.filename)})</span></h3>
        <div class="card-meta">${esc(d.metrics_line)}</div>
      </div>
      <div class="actions">
        <a class="btn btn-sm" href="/api/download/${encodeURIComponent(d.job_id)}/pdf" download>Download PDF (${Math.round(d.pdf_size / 1024)} KB)</a>
        <a class="btn btn-secondary btn-sm" href="/api/download/${encodeURIComponent(d.job_id)}/html" target="_blank">Preview HTML</a>
        <a class="btn btn-secondary btn-sm" href="/api/download/${encodeURIComponent(d.job_id)}/md" download>Download MD</a>
      </div>
    </div>
    <div class="sev-row">
      <div class="sev-box"><div class="lbl">Critical</div><div class="val crit">${d.severity_counts.Critical}</div></div>
      <div class="sev-box"><div class="lbl">High</div><div class="val high">${d.severity_counts.High}</div></div>
      <div class="sev-box"><div class="lbl">Medium</div><div class="val med">${d.severity_counts.Medium}</div></div>
      <div class="sev-box"><div class="lbl">Low / Hygiene</div><div class="val low">${d.severity_counts.Low}</div></div>
      <div class="sev-box"><div class="lbl">${esc(d.stat_label)}</div><div class="val">${esc(d.stat_value)}</div></div>
      ${d.cis_score !== undefined && d.cis_score !== null ? `<div class="sev-box"><div class="lbl">CIS Benchmark</div><div class="val">${esc(d.cis_score)}%</div></div>` : ''}
    </div>
    <div class="findings-preview">
      <h4>Key Findings Detected</h4>
      <ul>${topFindingsHtml || '<li>No findings detected.</li>'}</ul>
    </div>
  `;
  resultsList.prepend(card);
  const sel = document.getElementById('chatJobSelect');
  if (sel && !Array.from(sel.options).some(o => o.value === d.job_id)) {
    const opt = document.createElement('option');
    opt.value = d.job_id;
    opt.textContent = `${d.hostname} (${d.filename})`;
    sel.appendChild(opt);
    sel.value = d.job_id;
  }
}

const chatMessages = document.getElementById('chatMessages');
const chatInput = document.getElementById('chatInput');
const chatSendBtn = document.getElementById('chatSendBtn');
const chatHistory = [];

function appendChat(role, text) {
  const div = document.createElement('div');
  div.className = `chat-msg ${role}`;
  div.textContent = text;
  chatMessages.appendChild(div);
  chatMessages.scrollTop = chatMessages.scrollHeight;
  return div;
}

async function sendChat() {
  const msg = chatInput.value.trim();
  if (!msg) return;
  const jobId = document.getElementById('chatJobSelect').value;
  const model = document.getElementById('chatModel').value.trim() || 'qwen3:8b';
  chatInput.value = '';
  appendChat('user', msg);
  const thinking = appendChat('assistant', 'Thinking...');
  try {
    const resp = await fetch('/api/chat', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ job_id: jobId, message: msg, model, history: chatHistory }),
    });
    const data = await resp.json();
    if (!resp.ok) throw new Error(data.error || `HTTP ${resp.status}`);
    thinking.textContent = data.reply;
    chatHistory.push({ role: 'user', content: msg }, { role: 'assistant', content: data.reply });
  } catch (err) {
    thinking.textContent = `Error: ${err.message}`;
  }
}

chatSendBtn.addEventListener('click', sendChat);
chatInput.addEventListener('keydown', (e) => {
  if (e.key === 'Enter' && !e.shiftKey) { e.preventDefault(); sendChat(); }
});

// Load any existing session jobs on refresh
(async function loadHistory() {
  try {
    const r = await fetch('/api/jobs');
    if (r.ok) {
      const jobs = await r.json();
      for (const j of jobs) prependReportCard(j);
    }
  } catch (_) {}
})();
</script>
</body>
</html>
"""


class AuditHTTPHandler(BaseHTTPRequestHandler):
    """HTTP request handler for the PAN-OS XML audit web application."""

    server_version = "PANOSAuditStudio/1.0"

    def _send_json(self, status: int, payload: Any) -> None:
        data = json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self) -> None:  # noqa: N802
        path = self.path.split("?", 1)[0]
        if path == "/" or path == "/index.html":
            body = INDEX_HTML.encode("utf-8")
            self.send_response(HTTPStatus.OK)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return

        if path == "/api/jobs":
            self._send_json(HTTPStatus.OK, [j["summary"] for j in JOBS.values()])
            return

        m = re.match(r"^/api/download/([A-Za-z0-9_-]+)/(pdf|html|md)$", path)
        if m:
            job_id, fmt = m.group(1), m.group(2)
            job = JOBS.get(job_id)
            if not job:
                self._send_json(HTTPStatus.NOT_FOUND, {"error": "Report not found"})
                return
            fpath: Path = job[f"{fmt}_path"]
            if not fpath.exists():
                self._send_json(HTTPStatus.NOT_FOUND, {"error": "Generated file missing"})
                return
            data = fpath.read_bytes()
            ctype = {
                "pdf": "application/pdf",
                "html": "text/html; charset=utf-8",
                "md": "text/markdown; charset=utf-8",
            }[fmt]
            disp = "inline" if fmt == "html" else f'attachment; filename="{fpath.name}"'
            self.send_response(HTTPStatus.OK)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Disposition", disp)
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)
            return

        self._send_json(HTTPStatus.NOT_FOUND, {"error": "Not found"})

    def do_POST(self) -> None:  # noqa: N802
        path = self.path.split("?", 1)[0]
        if path == "/api/chat":
            try:
                length = int(self.headers.get("Content-Length", "0"))
                payload = json.loads(self.rfile.read(length).decode("utf-8"))
                msg = str(payload.get("message", "")).strip()
                if not msg:
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Empty message."})
                    return
                model = str(payload.get("model") or "qwen3:8b").strip()
                job_id = str(payload.get("job_id") or "")
                history = payload.get("history") or []

                sys_prompt = "You are a helpful network & firewall security engineer."
                job = JOBS.get(job_id)
                if job and job.get("config_text"):
                    cfg_excerpt = job["config_text"][:24000]
                    sys_prompt += (
                        f"\n\nUse the following configuration file ({job['summary']['filename']}, "
                        f"hostname {job['summary']['hostname']}) to answer the user's questions accurately:\n"
                        f"```\n{cfg_excerpt}\n```"
                    )

                messages = [{"role": "system", "content": sys_prompt}]
                for h in history[-8:]:
                    if isinstance(h, dict) and h.get("role") in ("user", "assistant"):
                        messages.append({"role": h["role"], "content": str(h.get("content", ""))})
                messages.append({"role": "user", "content": msg})

                req = urllib.request.Request(
                    "http://127.0.0.1:11434/api/chat",
                    data=json.dumps({"model": model, "messages": messages, "stream": False}).encode("utf-8"),
                    headers={"Content-Type": "application/json"},
                    method="POST",
                )
                with urllib.request.urlopen(req, timeout=120) as resp:
                    res_data = json.loads(resp.read().decode("utf-8"))
                reply = res_data.get("message", {}).get("content", "")
                self._send_json(HTTPStatus.OK, {"reply": reply})
            except urllib.error.URLError as exc:
                self._send_json(HTTPStatus.BAD_GATEWAY, {"error": f"Cannot reach Ollama at 127.0.0.1:11434 ({exc.reason})."})
            except Exception as exc:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
            return

        if path != "/api/audit":
            self._send_json(HTTPStatus.NOT_FOUND, {"error": "Not found"})
            return

        try:
            length = int(self.headers.get("Content-Length", "0"))
            if length <= 0 or length > 50 * 1024 * 1024:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Invalid or oversized payload (max 50 MB)."})
                return
            raw = self.rfile.read(length)
            filename = unquote(self.headers.get("X-Filename", "uploaded_config.cfg"))
            cfg_password = unquote(self.headers.get("X-Config-Password", ""))
            prefix = raw[:500].decode("utf-8", errors="replace")

            is_panos_xml = prefix.lstrip().startswith("<") and "<config" in prefix
            if is_panos_xml:
                cfg_text = raw.decode("utf-8", errors="replace")
                audit = audit_panos_xml(cfg_text, filename=filename)
                html_text = render_html(audit)
                md_text = render_markdown(audit)
                device_kind = "firewall"
                metrics_line = (
                    f"PAN-OS {audit['panos_version']} • Template: {audit['template_name']} • "
                    f"{audit['counts']['sec_rules']} Security Rules • {audit['counts']['nat_rules']} NAT • "
                    f"{audit['counts']['addrs']} Addresses ({audit['counts']['unused_addrs_pct']}% unused)"
                )
                stat_label = "Zones / Intfs"
                stat_value = f"{audit['counts']['zones']} / {audit['counts']['interfaces']}"
            else:
                audit = audit_switch_config(raw, filename=filename, password=cfg_password)
                cfg_text = raw.decode("utf-8", errors="replace") if not raw.startswith(b"#FGBK|") else render_switch_markdown(audit)
                html_text = render_switch_html(audit)
                md_text = render_switch_markdown(audit)
                device_kind = "switch"
                cis = audit.get("cis_benchmark", {})
                metrics_line = (
                    f"{audit['vendor']} • OS: {audit['os_version']} • "
                    f"{audit['counts']['active_interfaces']}/{audit['counts']['interfaces']} Active Intfs • "
                    f"{audit['counts']['access_ports']} Access / {audit['counts']['trunk_ports']} Trunks • "
                    f"{audit['counts']['vlans']} VLANs • CIS Score: {cis.get('score_pct', 'N/A')}%"
                )
                stat_label = "Ports (Acc/Trk)"
                stat_value = f"{audit['counts']['access_ports']} / {audit['counts']['trunk_ports']}"

            job_id = uuid.uuid4().hex[:12]
            job_dir = REPORTS_DIR / job_id
            job_dir.mkdir(parents=True, exist_ok=True)
            base_name = f"Audit_Report_{_safe_stem(audit['hostname'])}"

            html_path = job_dir / f"{base_name}.html"
            md_path = job_dir / f"{base_name}.md"
            pdf_path = job_dir / f"{base_name}.pdf"

            html_path.write_text(html_text, encoding="utf-8")
            md_path.write_text(md_text, encoding="utf-8")
            generate_pdf_from_html(html_text, pdf_path)

            summary = {
                "job_id": job_id,
                "created_at": datetime.now().isoformat(timespec="seconds"),
                "device_kind": device_kind,
                "filename": filename,
                "hostname": audit["hostname"],
                "metrics_line": metrics_line,
                "stat_label": stat_label,
                "stat_value": stat_value,
                "severity_counts": audit["severity_counts"],
                "cis_score": audit.get("cis_benchmark", {}).get("score_pct"),
                "counts": audit["counts"],
                "top_findings": [
                    {"fid": f["fid"], "severity": f["severity"], "title": f["title"]}
                    for f in audit["findings"][:6]
                ],
                "pdf_size": pdf_path.stat().st_size,
            }
            JOBS[job_id] = {
                "summary": summary,
                "pdf_path": pdf_path,
                "html_path": html_path,
                "md_path": md_path,
                "config_text": cfg_text,
            }
            self._send_json(HTTPStatus.OK, summary)
        except Exception as exc:
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})


def main() -> None:
    parser = argparse.ArgumentParser(description="Start the PAN-OS XML Audit Web App.")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8765)
    args = parser.parse_args()

    srv = ThreadingHTTPServer((args.host, args.port), AuditHTTPHandler)
    print(f"PAN-OS Audit Studio running at http://{args.host}:{args.port}", flush=True)
    srv.serve_forever()


if __name__ == "__main__":
    main()
