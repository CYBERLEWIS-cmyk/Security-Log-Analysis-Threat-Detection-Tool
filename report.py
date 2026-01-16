from __future__ import annotations

import json
from datetime import datetime
from pathlib import Path
from typing import Any, Dict

from jinja2 import BaseLoader, Environment

from .models import AnalysisResult

_HTML_TEMPLATE = """
<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8"/>
  <meta name="viewport" content="width=device-width,initial-scale=1"/>
  <title>LogSentinel Report</title>
  <style>
    :root{--bg:#0b1020;--card:#111a33;--muted:#9aa4bf;--txt:#e8ecf8;--accent:#7c5cff;--ok:#2ad67a;--warn:#ffb020;--bad:#ff5c77;}
    *{box-sizing:border-box}
    body{margin:0;font-family:system-ui,-apple-system,Segoe UI,Roboto,Arial,sans-serif;background:linear-gradient(135deg,var(--bg),#070b17);color:var(--txt)}
    .wrap{max-width:1100px;margin:0 auto;padding:28px}
    h1{font-size:28px;margin:0 0 6px}
    .sub{color:var(--muted);margin:0 0 18px}
    .grid{display:grid;grid-template-columns:repeat(4,1fr);gap:12px;margin:18px 0 22px}
    .stat{background:rgba(255,255,255,.04);border:1px solid rgba(255,255,255,.08);border-radius:14px;padding:14px}
    .stat .k{color:var(--muted);font-size:12px}
    .stat .v{font-size:18px;margin-top:6px}
    .bar{display:flex;gap:10px;flex-wrap:wrap;align-items:center;margin:10px 0 18px}
    .input{flex:1;min-width:220px;background:rgba(255,255,255,.04);border:1px solid rgba(255,255,255,.1);border-radius:12px;padding:12px;color:var(--txt)}
    .pill{padding:8px 10px;border-radius:999px;border:1px solid rgba(255,255,255,.12);background:rgba(255,255,255,.04);color:var(--muted);font-size:12px}
    .card{background:rgba(255,255,255,.04);border:1px solid rgba(255,255,255,.08);border-radius:16px;padding:16px;margin:12px 0}
    .row{display:flex;justify-content:space-between;gap:12px;align-items:flex-start}
    .sev{font-weight:700;font-size:12px;letter-spacing:.06em;text-transform:uppercase;padding:6px 10px;border-radius:999px}
    .sev.High{background:rgba(255,92,119,.16);color:var(--bad);border:1px solid rgba(255,92,119,.35)}
    .sev.Medium{background:rgba(255,176,32,.14);color:var(--warn);border:1px solid rgba(255,176,32,.35)}
    .sev.Low{background:rgba(42,214,122,.12);color:var(--ok);border:1px solid rgba(42,214,122,.35)}
    .tags{display:flex;gap:8px;flex-wrap:wrap;margin-top:10px}
    .tag{font-size:12px;padding:4px 8px;border-radius:999px;background:rgba(124,92,255,.12);border:1px solid rgba(124,92,255,.28);color:#cdbfff}
    a.tag{text-decoration:none}
    details{margin-top:12px}
    summary{cursor:pointer;color:#cdbfff}
    pre{white-space:pre-wrap;word-break:break-word;background:rgba(0,0,0,.25);border:1px solid rgba(255,255,255,.08);border-radius:12px;padding:10px;color:#d7def8}
    .footer{color:var(--muted);font-size:12px;margin-top:26px}
    @media (max-width:900px){.grid{grid-template-columns:repeat(2,1fr)}}
    @media (max-width:520px){.grid{grid-template-columns:1fr}}
  </style>
</head>
<body>
  <div class="wrap">
    <h1>LogSentinel Report</h1>
    <p class="sub">Generated {{ generated_at }} | Events: {{ stats.total_events }} | Findings: {{ findings|length }}</p>

    <div class="grid">
      <div class="stat"><div class="k">Unique source IPs</div><div class="v">{{ stats.unique_src_ips }}</div></div>
      <div class="stat"><div class="k">Unique users observed</div><div class="v">{{ stats.unique_users }}</div></div>
      <div class="stat"><div class="k">Time range (start)</div><div class="v">{{ stats.time_range.start if stats.time_range else '—' }}</div></div>
      <div class="stat"><div class="k">Time range (end)</div><div class="v">{{ stats.time_range.end if stats.time_range else '—' }}</div></div>
    </div>

    <div class="bar">
      <input id="q" class="input" placeholder="Search findings (title, summary, tags, MITRE, IP, user)…"/>
      <span class="pill">Tip: type an IP, username, "T1110", or "bruteforce"</span>
    </div>

    <h2 style="margin:0 0 8px">Findings</h2>

    {% if findings|length == 0 %}
      <div class="card">No findings generated for this input. Consider lowering thresholds or increasing the window.</div>
    {% endif %}

    <div id="findings">
      {% for f in findings %}
      <article class="card finding" data-text="{{ (f.title ~ ' ' ~ f.summary ~ ' ' ~ (f.tags|join(' ')) ~ ' ' ~ (f.mitre|tojson) ~ ' ' ~ (f.impacted_entities|tojson))|lower }}">
        <div class="row">
          <div>
            <div class="sev {{ f.severity }}">{{ f.severity }}</div>
            <h3 style="margin:10px 0 6px">{{ f.title }}</h3>
            <div style="color:var(--muted)">{{ f.summary }}</div>

            <div class="tags">
              {% for t in f.tags %}<span class="tag">{{ t }}</span>{% endfor %}
            </div>

            {% if f.mitre|length %}
              <div class="tags">
                {% for m in f.mitre %}
                  <a class="tag" href="{{ m.url }}" target="_blank" rel="noreferrer">{{ m.id }} — {{ m.name }}</a>
                {% endfor %}
              </div>
            {% endif %}
          </div>

          <div style="text-align:right;color:var(--muted);font-size:12px">
            <div>ID: {{ f.id }}</div>
            {% if f.evidence|length %}<div>First seen: {{ f.evidence[0].timestamp }}</div>{% endif %}
          </div>
        </div>

        <details>
          <summary>Evidence & recommendation</summary>
          <p><strong>Recommendation:</strong> {{ f.recommendation }}</p>
          {% for e in f.evidence %}
            <pre>[{{ e.timestamp }}] {{ e.message }}</pre>
          {% endfor %}
        </details>
      </article>
      {% endfor %}
    </div>

    <h2 style="margin:26px 0 8px">Timeline (last 80 events)</h2>
    <div class="card">
      {% for e in timeline %}
        <pre>[{{ e.timestamp }}] {{ e.action }} | {{ e.program }} | {{ e.raw }}</pre>
      {% endfor %}
    </div>

    <div class="footer">
      LogSentinel is a portfolio demo. Parsing and detections are best-effort and should be validated before operational use.
      MITRE ATT&CK is a registered trademark of The MITRE Corporation.
    </div>
  </div>

  <script>
    const q = document.getElementById('q');
    const cards = Array.from(document.querySelectorAll('.finding'));
    function apply(){
      const s = (q.value || '').trim().toLowerCase();
      for (const c of cards){
        const t = c.getAttribute('data-text') || '';
        c.style.display = (!s || t.includes(s)) ? '' : 'none';
      }
    }
    q.addEventListener('input', apply);
  </script>
</body>
</html>
"""


def write_reports(result: AnalysisResult, out_dir: str) -> Dict[str, str]:
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)

    stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    html_path = out / f"logsentinel_report_{stamp}.html"
    json_path = out / f"logsentinel_report_{stamp}.json"

    payload: Dict[str, Any] = {
        "generated_at": datetime.now().isoformat(),
        "stats": result.stats,
        "findings": [
            {
                "id": f.id,
                "title": f.title,
                "severity": f.severity,
                "summary": f.summary,
                "recommendation": f.recommendation,
                "tags": f.tags,
                "mitre": f.mitre,
                "impacted_entities": f.impacted_entities,
                "evidence": [{"timestamp": e.timestamp.isoformat(), "message": e.message} for e in f.evidence],
            }
            for f in result.findings
        ],
        "events": [
            {
                "timestamp": e.timestamp.isoformat(),
                "host": e.host,
                "program": e.program,
                "action": e.action,
                "username": e.username,
                "src_ip": e.src_ip,
                "src_port": e.src_port,
                "auth_method": e.auth_method,
                "metadata": e.metadata,
                "raw": e.raw,
            }
            for e in result.events
        ],
    }

    json_path.write_text(json.dumps(payload, indent=2), encoding="utf-8")

    # HTML
    env = Environment(loader=BaseLoader(), autoescape=False)
    env.filters["tojson"] = lambda v: json.dumps(v, ensure_ascii=False)
    template = env.from_string(_HTML_TEMPLATE)
    html = template.render(
        generated_at=datetime.now().isoformat(timespec="seconds"),
        stats=result.stats,
        findings=result.findings,
        timeline=result.events[-80:],
    )
    html_path.write_text(html, encoding="utf-8")

    return {"html": str(html_path), "json": str(json_path)}
