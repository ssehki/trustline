from flask import Flask, request, jsonify, render_template_string
import requests
from urllib.parse import urlparse

app = Flask(__name__)

# Headers we check for. "name" is the plain-language label a non-technical
# visitor sees first; "technical" is the real header name shown in small
# text underneath for anyone who does recognize it; "why" explains the
# risk in everyday terms.
SECURITY_HEADERS = [
    {
        "key": "Strict-Transport-Security",
        "name": "Keeps the connection locked once it's secure",
        "technical": "Strict-Transport-Security (HSTS)",
        "why": "Once your browser connects safely, this stops the site from ever quietly bumping you back down to an unprotected connection."
    },
    {
        "key": "Content-Security-Policy",
        "name": "Blocks unapproved scripts from running",
        "technical": "Content-Security-Policy",
        "why": "Limits what code is allowed to run on the page, so a hacked ad or comment box can't hijack the site and steal your info."
    },
    {
        "key": "X-Frame-Options",
        "name": "Can't be secretly embedded in another site",
        "technical": "X-Frame-Options",
        "why": "Stops other sites from invisibly wrapping this page inside theirs to trick you into clicking something you didn't mean to."
    },
    {
        "key": "X-Content-Type-Options",
        "name": "Files can't be disguised as something else",
        "technical": "X-Content-Type-Options",
        "why": "Stops the browser from misreading a file's type in a way an attacker could use to sneak in malicious code."
    },
    {
        "key": "Referrer-Policy",
        "name": "Limits what leaks when you click a link",
        "technical": "Referrer-Policy",
        "why": "Controls how much of the page you were just on gets shared with the next site you land on."
    },
    {
        "key": "Permissions-Policy",
        "name": "Camera, mic, and location locked by default",
        "technical": "Permissions-Policy",
        "why": "Blocks the page from accessing your camera, microphone, or location unless it explicitly asks and needs to."
    },
]


def grade_from_score(passed, total):
    pct = passed / total
    if pct >= 0.9:
        return "A"
    if pct >= 0.7:
        return "B"
    if pct >= 0.5:
        return "C"
    if pct >= 0.3:
        return "D"
    return "F"


@app.route("/analyze", methods=["POST"])
def analyze():
    data = request.get_json(silent=True) or {}
    url = (data.get("url") or "").strip()

    if not url:
        return jsonify({"error": "Enter a URL to audit."}), 400

    if not url.startswith(("http://", "https://")):
        url = "https://" + url

    parsed = urlparse(url)
    if not parsed.netloc:
        return jsonify({"error": "That doesn't look like a valid URL."}), 400

    try:
        resp = requests.get(
            url,
            timeout=8,
            allow_redirects=True,
            headers={"User-Agent": "VaultCheck-HeaderAudit/1.0"},
        )
    except requests.exceptions.SSLError:
        return jsonify({"error": "SSL certificate issue — could not verify HTTPS."}), 502
    except requests.exceptions.ConnectionError:
        return jsonify({"error": "Could not connect to that host."}), 502
    except requests.exceptions.Timeout:
        return jsonify({"error": "Request timed out."}), 504
    except requests.exceptions.RequestException:
        return jsonify({"error": "Could not fetch that URL."}), 502

    final_scheme = urlparse(resp.url).scheme
    https_enabled = final_scheme == "https"

    results = []
    passed = 0
    for h in SECURITY_HEADERS:
        present = h["key"] in resp.headers
        if present:
            passed += 1
        results.append({
            "name": h["name"],
            "technical": h["technical"],
            "present": present,
            "why": h["why"],
            "value": resp.headers.get(h["key"], None),
        })

    total_checks = len(SECURITY_HEADERS) + 1  # +1 for HTTPS
    passed_total = passed + (1 if https_enabled else 0)
    grade = grade_from_score(passed_total, total_checks)

    return jsonify({
        "url": resp.url,
        "status_code": resp.status_code,
        "https_enabled": https_enabled,
        "grade": grade,
        "passed": passed_total,
        "total": total_checks,
        "results": results,
    })


@app.route("/")
def index():
    return render_template_string(LANDING)


@app.route("/audit")
def audit_page():
    return render_template_string(PAGE)


LANDING = r"""
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>Trustline — Security Header Audits</title>
<link rel="preconnect" href="https://fonts.googleapis.com">
<link href="https://fonts.googleapis.com/css2?family=Fraunces:opsz,wght@9..144,300;9..144,500;9..144,600&family=IBM+Plex+Mono:wght@400;500;600&display=swap" rel="stylesheet">
<style>
  :root{
    --bg:#15130f; --surface:#1e1b16; --cream:#ede4d3; --muted:#8c8474;
    --gold:#b9955c; --alert:#9c4a36; --hairline:#35312a;
  }
  *{box-sizing:border-box;}
  body{margin:0;min-height:100vh;background:var(--bg);
    background-image:radial-gradient(circle at 50% 30%, rgba(185,149,92,0.08), transparent 60%);
    color:var(--cream);font-family:'IBM Plex Mono',monospace;
    display:flex;align-items:center;justify-content:center;padding:24px;text-align:center;}
  .hero{max-width:560px;}
  .eyebrow{font-size:11px;letter-spacing:.16em;text-transform:uppercase;color:var(--gold);margin:0 0 18px;}
  h1{font-family:'Fraunces',serif;font-weight:500;font-size:clamp(48px,9vw,72px);margin:0 0 22px;letter-spacing:-.02em;}
  .tagline{color:var(--muted);font-size:15px;line-height:1.75;margin:0 0 40px;}
  .cta{display:inline-block;padding:15px 34px;background:var(--gold);color:var(--bg);
    text-decoration:none;font-family:'IBM Plex Mono',monospace;font-weight:600;font-size:12px;
    letter-spacing:.08em;text-transform:uppercase;transition:opacity .2s;}
  .cta:hover{opacity:.85;}
  .footnote{margin-top:52px;font-size:11px;color:var(--muted);letter-spacing:.02em;}
</style>
</head>
<body>
  <div class="hero">
    <p class="eyebrow">Security Audit Tool</p>
    <h1>Trustline</h1>
    <p class="tagline">Every site makes security promises in its HTTP headers — HTTPS, clickjacking protection, content security policy, and more. Trustline checks whether it's actually keeping them, and grades the result in seconds.</p>
    <a class="cta" href="/audit">Audit a site &rarr;</a>
    <p class="footnote">Built by Rehi · Nothing you enter is stored or logged</p>
  </div>
</body>
</html>
"""

PAGE = r"""
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>Header Audit — Security Header Scanner</title>
<link rel="preconnect" href="https://fonts.googleapis.com">
<link href="https://fonts.googleapis.com/css2?family=Fraunces:opsz,wght@9..144,300;9..144,500;9..144,600&family=IBM+Plex+Mono:wght@400;500;600&display=swap" rel="stylesheet">
<style>
  :root{
    --bg:#15130f; --surface:#1e1b16; --cream:#ede4d3; --muted:#8c8474;
    --gold:#b9955c; --alert:#9c4a36; --amber:#b98a4e; --sage:#7e8b6e; --hairline:#35312a;
  }
  *{box-sizing:border-box;}
  body{margin:0;min-height:100vh;background:var(--bg);
    background-image:radial-gradient(circle at 50% 0%, rgba(185,149,92,0.06), transparent 60%);
    color:var(--cream);font-family:'IBM Plex Mono',monospace;display:flex;justify-content:center;padding:48px 20px;}
  .card{width:100%;max-width:560px;background:var(--surface);border:1px solid var(--hairline);border-radius:2px;padding:40px 32px;}
  .eyebrow{font-size:11px;letter-spacing:.14em;text-transform:uppercase;color:var(--gold);margin:0 0 14px;}
  h1{font-family:'Fraunces',serif;font-weight:500;font-size:34px;margin:0 0 10px;letter-spacing:-.01em;}
  .sub{color:var(--muted);font-size:13px;line-height:1.6;margin:0 0 28px;}
  .input-row{display:flex;border:1px solid var(--hairline);background:var(--bg);}
  #url{flex:1;background:transparent;border:none;outline:none;color:var(--cream);font-family:'IBM Plex Mono',monospace;font-size:14px;padding:14px 16px;}
  .audit-btn{width:100%;margin-top:12px;padding:13px;background:var(--gold);color:var(--bg);border:none;
    font-family:'IBM Plex Mono',monospace;font-weight:600;font-size:12px;letter-spacing:.08em;text-transform:uppercase;cursor:pointer;transition:opacity .2s;}
  .audit-btn:hover{opacity:.85;} .audit-btn:disabled{opacity:.5;cursor:wait;}
  .error{color:var(--alert);font-size:12.5px;margin-top:12px;}
  .result{margin-top:32px;}
  .grade-row{display:flex;align-items:baseline;gap:14px;margin-bottom:6px;}
  .grade{font-family:'Fraunces',serif;font-size:52px;line-height:1;}
  .grade-sub{color:var(--muted);font-size:12px;}
  .final-url{color:var(--muted);font-size:11px;word-break:break-all;margin:0 0 22px;}
  .checklist{list-style:none;margin:0;padding:0;border-top:1px solid var(--hairline);}
  .checklist li{border-bottom:1px solid var(--hairline);padding:12px 0;}
  .row{display:flex;align-items:center;gap:10px;font-size:13px;}
  .row.pass{color:var(--cream);} .row.fail{color:var(--muted);}
  .mark{width:14px;text-align:center;font-size:12px;}
  .row.pass .mark{color:var(--sage);} .row.fail .mark{color:var(--alert);}
  .tech{font-size:9px;color:var(--gold);text-transform:uppercase;letter-spacing:.06em;margin:3px 0 0 24px;opacity:.7;}
  .why{font-size:11px;color:var(--muted);margin:5px 0 0 24px;line-height:1.5;}
</style>
</head>
<body>
<div class="card">
  <a href="/" style="color:var(--muted);font-size:11px;text-decoration:none;">&larr; Trustline</a>
  <p class="eyebrow" style="margin-top:14px;">Security Audit · Header Scanner</p>
  <h1>Header Audit</h1>
  <p class="sub">Enter any live site and see which HTTP security headers it's actually sending — the same headers browsers and scanners use to judge how a site defends itself.</p>

  <div class="input-row">
    <input id="url" type="text" placeholder="example.com" autocomplete="off" spellcheck="false">
  </div>
  <button id="audit-btn" class="audit-btn">Run audit</button>
  <p class="error" id="error" hidden></p>

  <div id="result" class="result" hidden>
    <div class="grade-row">
      <span class="grade" id="grade"></span>
      <span class="grade-sub" id="grade-sub"></span>
    </div>
    <p class="final-url" id="final-url"></p>
    <ul class="checklist" id="checklist"></ul>
  </div>
</div>

<script>
  const urlInput = document.getElementById('url');
  const btn = document.getElementById('audit-btn');
  const errorEl = document.getElementById('error');
  const result = document.getElementById('result');
  const gradeEl = document.getElementById('grade');
  const gradeSub = document.getElementById('grade-sub');
  const finalUrl = document.getElementById('final-url');
  const checklist = document.getElementById('checklist');

  const gradeColor = { A: 'var(--gold)', B: 'var(--sage)', C: 'var(--amber)', D: 'var(--amber)', F: 'var(--alert)' };

  async function runAudit(){
    const url = urlInput.value.trim();
    if (!url) { urlInput.focus(); return; }

    btn.disabled = true;
    btn.textContent = 'Fetching headers…';
    errorEl.hidden = true;
    result.hidden = true;

    try {
      const res = await fetch('/analyze', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ url })
      });
      const data = await res.json();

      if (!res.ok) {
        errorEl.textContent = data.error || 'Something went wrong.';
        errorEl.hidden = false;
        return;
      }

      gradeEl.textContent = data.grade;
      gradeEl.style.color = gradeColor[data.grade] || 'var(--cream)';
      gradeSub.textContent = `${data.passed}/${data.total} checks passed · HTTP ${data.status_code}`;
      finalUrl.textContent = data.url;

      checklist.innerHTML = '';

      const httpsLi = document.createElement('li');
      httpsLi.innerHTML = `
        <div class="row ${data.https_enabled ? 'pass' : 'fail'}">
          <span class="mark">${data.https_enabled ? '✓' : '✕'}</span>
          <span>Your connection to this site is encrypted</span>
        </div>
        <p class="tech">HTTPS</p>
        <p class="why">Scrambles the data traveling between your browser and this site, so nobody snooping on the connection in between can read it.</p>`;
      checklist.appendChild(httpsLi);

      data.results.forEach(r => {
        const li = document.createElement('li');
        li.innerHTML = `
          <div class="row ${r.present ? 'pass' : 'fail'}">
            <span class="mark">${r.present ? '✓' : '✕'}</span>
            <span>${r.name}</span>
          </div>
          <p class="tech">${r.technical}</p>
          <p class="why">${r.why}</p>`;
        checklist.appendChild(li);
      });

      result.hidden = false;
    } catch (e) {
      errorEl.textContent = 'Could not reach the audit server. Try again.';
      errorEl.hidden = false;
    } finally {
      btn.disabled = false;
      btn.textContent = 'Run audit';
    }
  }

  btn.addEventListener('click', runAudit);
  urlInput.addEventListener('keydown', e => { if (e.key === 'Enter') runAudit(); });
</script>
</body>
</html>
"""

if __name__ == "__main__":
    app.run(debug=True)
