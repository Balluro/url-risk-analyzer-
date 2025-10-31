# app.py - Full feature URL Risk Analyzer (complete single-file)
# - WHOIS, DNS->IP, GeoIP, TLS
# - VirusTotal, AbuseIPDB, ProxyCheck, URLhaus, OTX (optional)
# - History (sqlite), Blacklist, Alerts (Slack/SendGrid/Gmail SMTP fallback)
# - Map (Leaflet) single-marker, Chart.js risk donut
# - /report compatibility, /history, /map, /blacklist, /alerts, /export_csv
# - Fixes top-links z-index so links are clickable
# - Raw JSON removed from UI for a clean view
#
# Before running: create .env with API keys (optional) or set env vars.
# Backup your current app.py before replacing.

import os, json, socket, ssl, sqlite3, time, smtplib
from datetime import datetime
from email.message import EmailMessage
from urllib.parse import urlparse

from flask import Flask, request, render_template_string, redirect, url_for, jsonify, flash
import requests
import whois as whois_lib
from dotenv import load_dotenv

load_dotenv()

# Config
DATABASE = os.environ.get('DATABASE', 'url_risk_history.db')
VT_API_KEY = os.environ.get('VIRUSTOTAL_API_KEY', '').strip()
ABUSEIPDB_API_KEY = os.environ.get('ABUSEIPDB_API_KEY', '').strip()
PROXYCHECK_API_KEY = os.environ.get('PROXYCHECK_API_KEY', '').strip()
OTX_API_KEY = os.environ.get('OTX_API_KEY', '').strip()
URLHAUS_API_KEY = os.environ.get('URLHAUS_API_KEY', '').strip()
SENDGRID_API_KEY = os.environ.get('SENDGRID_API_KEY', '').strip()
SLACK_WEBHOOK_URL = os.environ.get('SLACK_WEBHOOK_URL', '').strip()
ALERT_THRESHOLD = int(os.environ.get('ALERT_THRESHOLD', '90'))

EMAIL_FALLBACK_SMTP_HOST = os.environ.get('EMAIL_FALLBACK_SMTP_HOST', 'smtp.gmail.com')
EMAIL_FALLBACK_SMTP_PORT = int(os.environ.get('EMAIL_FALLBACK_SMTP_PORT', '587'))
EMAIL_FALLBACK_SMTP_USER = os.environ.get('EMAIL_FALLBACK_SMTP_USER', '').strip()
EMAIL_FALLBACK_SMTP_PASS = os.environ.get('EMAIL_FALLBACK_SMTP_PASS', '').strip()
ALERT_EMAIL_FROM = os.environ.get('ALERT_EMAIL_FROM', EMAIL_FALLBACK_SMTP_USER)
ALERT_EMAIL_TO = os.environ.get('ALERT_EMAIL_TO', '').strip()

FLASK_SECRET = os.environ.get('FLASK_SECRET', 'dev-secret')

app = Flask(__name__)
app.secret_key = FLASK_SECRET

# Initialize DB/tables
def init_db():
    conn = sqlite3.connect(DATABASE)
    c = conn.cursor()
    c.execute('CREATE TABLE IF NOT EXISTS history (id INTEGER PRIMARY KEY, domain TEXT, created_at TEXT, data TEXT)')
    c.execute('CREATE TABLE IF NOT EXISTS alerts (id INTEGER PRIMARY KEY, domain TEXT, score INTEGER, reasons TEXT, sent_at TEXT, via TEXT)')
    c.execute('CREATE TABLE IF NOT EXISTS blacklist (id INTEGER PRIMARY KEY, domain TEXT, note TEXT, added_at TEXT)')
    conn.commit()
    conn.close()

init_db()

# DB helpers
def db_save_history(domain, payload):
    try:
        conn = sqlite3.connect(DATABASE)
        c = conn.cursor()
        c.execute('INSERT INTO history(domain, created_at, data) VALUES (?,?,?)',
                  (domain, datetime.utcnow().isoformat(), json.dumps(payload)))
        conn.commit()
        conn.close()
    except Exception as e:
        print("DB save error:", e)

def db_get_history(limit=500):
    conn = sqlite3.connect(DATABASE)
    c = conn.cursor()
    c.execute('SELECT id, domain, created_at, data FROM history ORDER BY id DESC LIMIT ?', (limit,))
    rows = c.fetchall()
    conn.close()
    out = []
    for r in rows:
        try:
            parsed = json.loads(r[3]) if r[3] else {}
        except:
            parsed = {}
        out.append({'id': r[0], 'domain': r[1], 'created_at': r[2], 'data': parsed})
    return out

def db_add_blacklist(domain, note=''):
    conn = sqlite3.connect(DATABASE)
    c = conn.cursor()
    c.execute('INSERT INTO blacklist(domain,note,added_at) VALUES (?,?,?)', (domain, note, datetime.utcnow().isoformat()))
    conn.commit()
    conn.close()

def db_get_blacklist():
    conn = sqlite3.connect(DATABASE)
    c = conn.cursor()
    c.execute('SELECT domain, note, added_at FROM blacklist ORDER BY id DESC')
    rows = c.fetchall()
    conn.close()
    return [{'domain': r[0], 'note': r[1], 'added_at': r[2]} for r in rows]

# Utilities
def normalize_target(raw):
    if not raw:
        return ''
    s = raw.strip()
    if s.startswith('http://') or s.startswith('https://'):
        try:
            p = urlparse(s)
            return p.netloc.lower()
        except:
            return s.lower()
    if '/' in s:
        s = s.split('/')[0]
    return s.lower()

def resolve_ip(domain):
    if not domain:
        return None
    try:
        addrs = socket.getaddrinfo(domain, None)
        if addrs:
            ip = addrs[0][4][0]
            return ip
    except Exception:
        return None
    return None

# WHOIS
def get_whois(domain):
    if not domain:
        return {'ok': False, 'error': 'no domain'}
    try:
        w = whois_lib.whois(domain)
        out = {}
        try:
            for k, v in w.items():
                try:
                    json.dumps(v)
                    out[k] = v
                except Exception:
                    out[k] = str(v)
        except Exception:
            out = {'raw': str(w)}
        return {'ok': True, 'whois': out}
    except Exception as e:
        return {'ok': False, 'error': str(e)}

# GeoIP
def ip_geolocation(ip):
    if not ip:
        return {}
    try:
        r = requests.get(f'https://ipinfo.io/{ip}/json', timeout=8)
        if r.status_code == 200:
            d = r.json()
            lat = lon = None
            if 'loc' in d and d['loc']:
                try:
                    parts = d['loc'].split(',')
                    lat = float(parts[0]); lon = float(parts[1])
                except:
                    lat = lon = None
            return {'ip': ip, 'country': d.get('country'), 'city': d.get('city'), 'org': d.get('org'), 'asn': d.get('org'), 'latitude': lat, 'longitude': lon, 'raw': d}
    except Exception:
        pass
    try:
        r = requests.get(f'http://ip-api.com/json/{ip}', timeout=8)
        if r.status_code == 200:
            d = r.json()
            return {'ip': ip, 'country': d.get('country'), 'city': d.get('city'), 'org': d.get('org'), 'asn': d.get('as'), 'latitude': d.get('lat'), 'longitude': d.get('lon'), 'raw': d}
    except Exception:
        pass
    return {'ip': ip}

# TLS
def tls_info(hostname):
    if not hostname:
        return {'ok': False, 'error': 'no hostname'}
    try:
        ctx = ssl.create_default_context()
        with socket.create_connection((hostname, 443), timeout=6) as sock:
            with ctx.wrap_socket(sock, server_hostname=hostname) as ssock:
                cert = ssock.getpeercert()
                return {'ok': True, 'cert': cert}
    except Exception as e:
        return {'ok': False, 'error': str(e)}

# VirusTotal domain
def virustotal_domain(domain):
    if not VT_API_KEY:
        return {'configured': False}
    try:
        headers = {'x-apikey': VT_API_KEY}
        r = requests.get(f'https://www.virustotal.com/api/v3/domains/{domain}', headers=headers, timeout=15)
        if r.status_code == 200:
            return {'configured': True, 'raw': r.json(), 'status': 200}
        else:
            return {'configured': True, 'error': f'status_{r.status_code}', 'text': r.text[:500], 'status': r.status_code}
    except Exception as e:
        return {'configured': True, 'error': str(e)}

# AbuseIPDB
def abuseipdb_lookup(ip):
    if not ABUSEIPDB_API_KEY:
        return {'configured': False}
    try:
        headers = {'Key': ABUSEIPDB_API_KEY, 'Accept': 'application/json'}
        r = requests.get('https://api.abuseipdb.com/api/v2/check', params={'ipAddress': ip, 'maxAgeInDays': 90}, headers=headers, timeout=12)
        if r.status_code == 200:
            return {'configured': True, 'raw': r.json()}
        else:
            return {'configured': True, 'error': f'status_{r.status_code}', 'text': r.text[:400]}
    except Exception as e:
        return {'configured': True, 'error': str(e)}

# ProxyCheck
def proxycheck_lookup(ip):
    try:
        params = {}
        if PROXYCHECK_API_KEY:
            params['key'] = PROXYCHECK_API_KEY
        params['vpn'] = 1
        params['risk'] = 1
        params['asn'] = 1
        r = requests.get(f'https://proxycheck.io/v2/{ip}', params=params, timeout=12)
        if r.status_code == 200:
            return {'raw': r.json()}
        else:
            return {'error': f'status_{r.status_code}', 'text': r.text[:300]}
    except Exception as e:
        return {'error': str(e)}

# URLhaus
def urlhaus_lookup(url_or_domain):
    try:
        r = requests.post('https://urlhaus-api.abuse.ch/v1/url/', data={'url': url_or_domain}, timeout=12)
        try:
            return {'status': r.status_code, 'raw': r.json()}
        except:
            return {'status': r.status_code, 'text': r.text}
    except Exception as e:
        return {'error': str(e)}

# OTX
def otx_lookup_domain(domain):
    if not domain:
        return {'checked': False, 'error': 'no domain'}
    url = f'https://otx.alienvault.com/api/v1/indicators/domain/{domain}/general'
    headers = {'User-Agent': 'URLRiskAnalyzer/1.0'}
    if OTX_API_KEY:
        headers['X-OTX-API-KEY'] = OTX_API_KEY
    last_err = None
    for attempt in range(1, 4):
        try:
            r = requests.get(url, headers=headers, timeout=20)
            if r.status_code == 200:
                j = r.json()
                pulse_count = int((j.get('pulse_info') or {}).get('count', 0) if isinstance(j.get('pulse_info'), dict) else 0)
                return {'checked': True, 'raw': j, 'pulse_count': pulse_count}
            elif r.status_code in (401, 403):
                return {'checked': False, 'error': f'auth_error_status_{r.status_code}', 'status': r.status_code}
            else:
                last_err = f'status_{r.status_code}'
        except requests.exceptions.Timeout:
            last_err = f'timeout_{attempt}'
            time.sleep(1 + attempt)
        except Exception as e:
            last_err = str(e)
            time.sleep(0.5)
    return {'checked': False, 'error': f'otx_lookup_failed_after_retries:{last_err}'}

# Risk scoring
def compute_risk(detail):
    score = 0
    reasons = []
    try:
        abuse_score = int(detail.get('abuse_score') or 0)
    except:
        abuse_score = 0
    if abuse_score:
        add = min(30, int(abuse_score / 5))
        score += add
        reasons.append(f'AbuseIPDB score: {abuse_score}')
    pulses = int(detail.get('otx_pulse_count') or 0)
    if pulses:
        add = min(25, int(pulses / 2))
        score += add
        reasons.append(f'OTX pulses count: {pulses}')
    vt_positives = int(detail.get('vt_positives') or 0)
    if vt_positives:
        add = min(25, vt_positives * 5)
        score += add
        reasons.append(f'VT positives: {vt_positives}')
    proxy_score = int(detail.get('proxy_score') or 0)
    if proxy_score:
        add = min(15, int(proxy_score / 4))
        score += add
        reasons.append(f'ProxyCheck risk={proxy_score}')
    headers_score = int(detail.get('headers_score') or 0)
    if headers_score:
        score += min(10, headers_score)
        reasons.append(f'Security headers weak (score {headers_score})')
    if detail.get('blacklisted'):
        score += 30
        reasons.append('Blacklisted')
    if score > 100:
        score = 100
    return {'score': score, 'reasons': reasons}

# Alerts: SendGrid, Gmail fallback, Slack
def send_email_sendgrid(subject, body, to_addr, from_addr):
    if not SENDGRID_API_KEY:
        return False, 'no_sendgrid_key'
    try:
        url = 'https://api.sendgrid.com/v3/mail/send'
        payload = {
            "personalizations": [{"to": [{"email": to_addr}], "subject": subject}],
            "from": {"email": from_addr},
            "content": [{"type": "text/plain", "value": body}]
        }
        headers = {"Authorization": f"Bearer {SENDGRID_API_KEY}", "Content-Type": "application/json"}
        r = requests.post(url, headers=headers, json=payload, timeout=12)
        if r.status_code in (200, 202):
            return True, None
        else:
            return False, f'status_{r.status_code}:{r.text[:300]}'
    except Exception as e:
        return False, str(e)

def send_email_gmail(subject, body, to_addr, from_addr):
    user = EMAIL_FALLBACK_SMTP_USER
    pwd = EMAIL_FALLBACK_SMTP_PASS
    if not (user and pwd):
        return False, 'gmail_not_configured'
    try:
        msg = EmailMessage()
        msg['Subject'] = subject
        msg['From'] = from_addr or user
        msg['To'] = to_addr
        msg.set_content(body)
        ctx = ssl.create_default_context()
        with smtplib.SMTP(EMAIL_FALLBACK_SMTP_HOST, EMAIL_FALLBACK_SMTP_PORT, timeout=15) as s:
            s.ehlo()
            s.starttls(context=ctx)
            s.ehlo()
            s.login(user, pwd)
            s.send_message(msg)
        return True, None
    except Exception as e:
        return False, str(e)

def send_slack_message(text):
    if not SLACK_WEBHOOK_URL:
        return False, 'no_slack_config'
    try:
        r = requests.post(SLACK_WEBHOOK_URL, json={'text': text}, timeout=8)
        if r.ok:
            return True, None
        else:
            return False, f'status_{r.status_code}'
    except Exception as e:
        return False, str(e)

def check_alert_and_notify(detail):
    try:
        score = int(detail.get('score', 0))
    except:
        score = 0
    try:
        thr = int(os.environ.get('ALERT_THRESHOLD', str(ALERT_THRESHOLD)))
    except:
        thr = ALERT_THRESHOLD
    if score < thr:
        return None
    domain = detail.get('domain', 'unknown')
    reasons = detail.get('reasons', [])
    short_reasons = ', '.join(reasons[:6]) if reasons else 'n/a'
    alert = {'domain': domain, 'score': score, 'reasons': reasons, 'sent_via': [], 'errors': []}
    subject = f"[URL Risk Alert] {domain} (score {score})"
    body = f"Domain: {domain}\nScore: {score}\nReasons: {short_reasons}\nChecked at: {datetime.utcnow().isoformat()}"

    ok, err = send_slack_message(f"*URL Risk Alert* — `{domain}`\nScore: {score}\nReasons: {short_reasons}")
    if ok:
        alert['sent_via'].append('slack')
    else:
        alert['errors'].append('slack:'+str(err))

    sg_ok = False
    if SENDGRID_API_KEY and ALERT_EMAIL_TO and ALERT_EMAIL_FROM:
        ok, err = send_email_sendgrid(subject, body, ALERT_EMAIL_TO, ALERT_EMAIL_FROM)
        if ok:
            alert['sent_via'].append('sendgrid')
            sg_ok = True
        else:
            alert['errors'].append('sendgrid:'+str(err))

    if not sg_ok and EMAIL_FALLBACK_SMTP_USER and EMAIL_FALLBACK_SMTP_PASS and ALERT_EMAIL_TO:
        ok, err = send_email_gmail(subject, body, ALERT_EMAIL_TO, ALERT_EMAIL_FROM or EMAIL_FALLBACK_SMTP_USER)
        if ok:
            alert['sent_via'].append('gmail')
        else:
            alert['errors'].append('gmail:'+str(err))

    try:
        conn = sqlite3.connect(DATABASE)
        c = conn.cursor()
        c.execute('INSERT INTO alerts(domain,score,reasons,sent_at,via) VALUES (?,?,?,?,?)',
                  (domain, score, json.dumps(reasons), datetime.utcnow().isoformat(), ','.join(alert['sent_via'])))
        conn.commit()
        conn.close()
    except Exception as e:
        alert['errors'].append('db:'+str(e))

    return alert

# HTML template: cleaned UI (raw JSON removed), top-links fixed
TEMPLATE = """
<!doctype html>
<html>
<head>
<meta charset="utf-8">
<title>URL Risk Analyzer</title>
<meta name="viewport" content="width=device-width,initial-scale=1">
<link href="https://cdn.jsdelivr.net/npm/bootstrap@5.3.0/dist/css/bootstrap.min.css" rel="stylesheet">
<style>
body {
    background: radial-gradient(circle at top left, #e6f0ff 0%, #f6f9ff 100%);
    font-family: 'Poppins', 'Segoe UI', sans-serif;
    color: #1e355b;
    margin: 0;
    padding: 0;
}

.header-bar {
    background: linear-gradient(90deg, #1e3c72, #2a5298);
    color: white;
    text-align: center;
    padding: 25px 15px;
    border-radius: 0 0 18px 18px;
    box-shadow: 0 4px 12px rgba(0,0,0,0.2);
}
.header-bar h2 {
    margin: 0;
    font-weight: 600;
    letter-spacing: 0.5px;
}
.subtitle {
    margin: 8px 0 0;
    font-size: 1.05rem;
    opacity: 0.9;
}

.container {
    max-width: 1200px;
    margin: 30px auto;
    padding: 30px 25px;
    background: #ffffff;
    border-radius: 20px;
    box-shadow: 0 10px 25px rgba(0, 0, 0, 0.08);
}

.big-title {
    display: none; /* replaced by header bar */
}

.top-links {
    text-align: center;
    margin-bottom: 18px;
    font-size: 1.1rem;
}
.top-links a {
    color: #1e4ba0;
    margin: 0 12px;
    text-decoration: none;
    font-weight: 500;
    transition: all 0.3s ease;
}
.top-links a:hover {
    color: #133372;
    text-decoration: underline;
}

.table {
    border-radius: 14px;
    overflow: hidden;
    font-size: 1rem;
}
.table thead {
    background-color: #e8f0ff;
    color: #102a56;
    font-weight: 600;
}
.table tbody tr:hover {
    background-color: #f6faff;
}

.btn-primary {
    background: linear-gradient(90deg, #1e4ba0, #2a7fd0);
    border: none;
    font-weight: 600;
    letter-spacing: 0.4px;
    box-shadow: 0 3px 8px rgba(30,75,160,0.25);
}
.btn-primary:hover {
    background: linear-gradient(90deg, #18427f, #2369a8);
}

.chart, .map {
    width: 48%;
    display: inline-block;
    vertical-align: top;
    height: 330px;
    border-radius: 14px;
    box-shadow: 0 6px 14px rgba(0,0,0,0.08);
    background: #fdfdff;
    margin-top: 10px;
}
.map {
    border: 1px solid #cfd9ef;
}

footer {
    text-align: center;
    color: #7d8fb8;
    font-size: 0.95rem;
    margin-top: 25px;
}

@media (max-width: 820px) {
    .chart, .map {
        width: 100%;
        height: 260px;
        margin-bottom: 15px;
    }
}
</style>






  
</head>
<body>
<div class="container py-3">
<div class="header-bar">
  <h2>🛡️ URL Risk Analyzer Dashboard</h2>
  <p class="subtitle">Analyze, visualize, and assess domain risks in real time</p>
</div>
  <h1 class="big-title">URL Risk Analyzer</h1>
  <form method="GET" action="/">
    <div class="input-group mb-3">
      <input type="text" name="domain" class="form-control" placeholder="example.com or https://example.com" value="{{request.args.get('domain','')}}">
      <button class="btn btn-primary">Analyze</button>
    </div>
  </form>

 <p class="top-links">
    <a href="{{ url_for('history', _external=True) }}" role="link" target="_self">History</a> •
    <a href="{{ url_for('map_full', _external=True) }}" role="link" target="_self">Map (full)</a> •
    <a href="{{ url_for('manage_blacklist', _external=True) }}" role="link" target="_self">Blacklist</a> •
    <a href="{{ url_for('export_csv', _external=True) }}" role="link" target="_self">Export CSV</a> •
    <a href="{{ url_for('alerts', _external=True) }}" role="link" target="_self">Alerts</a>
  </p>

  {% with messages = get_flashed_messages(with_categories=true) %}
    {% if messages %}
      {% for cat, msg in messages %}
        <div class="alert alert-{{ 'danger' if cat=='danger' else 'info' }}">{{msg}}</div>
      {% endfor %}
    {% endif %}
  {% endwith %}

  {% if domain %}
    <h3>Report</h3>
    <h5><a href="//{{domain}}" target="_blank">{{domain}}</a></h5>

    {% if alert_banner %}
      <div class="alert alert-danger">{{alert_banner}}</div>
    {% endif %}

    <div class="table-responsive">
      <table class="table table-bordered report-table">
        <thead>
          <tr class="table-head">
            <th>IP</th><th>Country</th><th>City</th><th>Latitude</th><th>Longitude</th><th>ASN</th><th>Org</th><th>Registrar</th><th>Expiry Date</th><th>Domain Age</th><th>TLS Issuer</th><th>Proxy/VPN</th><th>Blacklisted</th><th>Risk</th><th>VirusTotal</th><th>URLhaus</th><th>Phishing</th><th>OTX</th>
          </tr>
        </thead>
        <tbody>
          <tr>
            <td>{{report.ip or ''}}</td>
            <td>{{report.country or ''}}</td>
            <td>{{report.city or ''}}</td>
            <td>{{report.latitude or ''}}</td>
            <td>{{report.longitude or ''}}</td>
            <td>{{report.asn or ''}}</td>
            <td>{{report.org or ''}}</td>
            <td>{{report.registrar or ''}}</td>
            <td>{{report.expiry_date or ''}}</td>
            <td>{{report.domain_age or ''}}</td>
            <td>{{report.tls_issuer or ''}}</td>
            <td>{{report.proxy_label or ''}}</td>
            <td>{{ 'Yes' if report.blacklisted else 'No' }}</td>
            <td><span class="badge bg-info">{{report.risk_score}}</span></td>
            <td>{{report.vt_summary}}</td>
            <td>{{report.urlhaus_summary}}</td>
            <td>{{report.phishing_summary}}</td>
            <td>{{report.otx_summary}}</td>
          </tr>
        </tbody>
      </table>
    </div>

    <div class="row">
      <div class="col-md-6">

        <h6>AbuseIPDB</h6>
        <table class="table table-sm"><tbody>
          <tr><th>Abuse Score</th><td>{{report.abuse_score}}</td></tr>
          <tr><th>Country</th><td>{{report.abuse_country}}</td></tr>
        </tbody></table>
      </div>
      <div class="col-md-6">
        <h6>TLS</h6>
        <table class="table table-sm"><tbody>
          <tr><th>Issuer</th><td>{{report.tls_issuer}}</td></tr>
          <tr><th>Valid Until</th><td>{{report.tls_valid_until}}</td></tr>
        </tbody></table>

        <h6>VirusTotal summary</h6>
        <table class="table table-sm"><tbody>
          <tr><th>VT configured</th><td>{{report.vt_configured}}</td></tr>
          <tr><th>VT cached</th><td>{{report.vt_cached}}</td></tr>
          <tr><th>VT positives</th><td>{{report.vt_positives}}</td></tr>
        </tbody></table>
      </div>
    </div>

  

    <h6>Risk breakdown</h6>
    <ul>
      {% for r in report.risk_reasons %}
        <li>{{r}}</li>
      {% endfor %}
    </ul>

    <div class="mt-3">
      <div class="chart" style="max-width: 620px; margin: auto;">
  <h5>Risk Distribution</h5>
  <canvas id="riskChart" width="280" height="280" style="max-width:100%; height:auto;"></canvas>

</div>

      <div class="map" id="mapid"></div>
    </div>

  {% else %}
    <p>Enter a domain or URL above and press Analyze.</p>
  {% endif %}

  <footer class="mt-4 mb-4">
    <small>URL Risk Analyzer — demo. Keys optional for some features.</small>
  </footer>
</div>

<script src="https://cdn.jsdelivr.net/npm/chart.js@4.3.0/dist/chart.umd.min.js"></script>
<link rel="stylesheet" href="https://unpkg.com/leaflet@1.9.3/dist/leaflet.css" />
<script src="https://unpkg.com/leaflet@1.9.3/dist/leaflet.js"></script>
<script>
(function(){
  var report = {{ report_json|safe if report_json else 'null' }};
  if(!report) return;
  const ctx = document.getElementById('riskChart');
  const low = Math.max(0, 100 - report.score);
  const med = Math.max(0, (report.score>50?report.score-50:0));
  const high = Math.max(0, report.score - (low+med));
  const data = { labels:['Low','Medium','High'], datasets:[{ data:[low, med, high], backgroundColor:['#2ecc71','#f39c12','#e74c3c'] }] };
 new Chart(ctx, {
  type: 'doughnut',
  data: data,
  options: { cutout: 60 }
});

  try {
    var lat = report.latitude || 0;
    var lon = report.longitude || 0;
    var map = L.map('mapid', { zoomControl:true }).setView([lat, lon], (lat && lon)?5:2);
    L.tileLayer('https://{s}.tile.openstreetmap.org/{z}/{x}/{y}.png').addTo(map);
    if(lat && lon){
      var marker = L.marker([lat, lon]).addTo(map);
      marker.bindPopup(report.domain || 'Location').openPopup();
    }
  } catch(e){
    console.log('map error', e);
  }
})();
</script>
<footer class="footer-bar">
  <p>© 2025 Cyber Analytics Dashboard — Designed by <b>Mohammed Yaseen</b></p>
</footer>

<style>
.footer-bar {
    background: linear-gradient(90deg, #1e3c72, #2a5298);
    color: white;
    text-align: center;
    padding: 12px;
    font-size: 1rem;
    letter-spacing: 0.4px;
    border-radius: 12px 12px 0 0;
    box-shadow: 0 -3px 10px rgba(0,0,0,0.15);
    margin-top: 35px;
}
</style>

</body>
</html>
"""

# Routes
@app.route('/', methods=['GET'])
def index():
    raw = request.args.get('domain', '').strip()
    domain = normalize_target(raw) if raw else ''
    report = {}
    alert_banner = None

    if domain:
        # blacklist
        blacklisted = False
        for b in db_get_blacklist():
            if b['domain'].lower() == domain.lower():
                blacklisted = True
                break

        ip = resolve_ip(domain)
        geo = ip_geolocation(ip) if ip else {}
        who = get_whois(domain)
        tls = tls_info(domain)
        abuse = abuseipdb_lookup(ip) if ip else {'configured': False}
        proxy = proxycheck_lookup(ip) if ip else {}
        vt = virustotal_domain(domain)
        urlhaus = urlhaus_lookup(domain)
        phish = {'configured': False}
        otx = otx_lookup_domain(domain)

        report = {
            'domain': domain,
            'ip': ip,
            'country': geo.get('country'),
            'city': geo.get('city'),
            'latitude': geo.get('latitude'),
            'longitude': geo.get('longitude'),
            'asn': geo.get('asn'),
            'org': geo.get('org'),
            'registrar': (who.get('whois') or {}).get('registrar') if who.get('whois') else None,
            'expiry_date': (who.get('whois') or {}).get('expiration_date') if who.get('whois') else None,
            'domain_age': (who.get('whois') or {}).get('creation_date') if who.get('whois') else None,
            'tls_issuer': None,
            'tls_valid_until': None,
            'abuse_score': (abuse.get('raw') or {}).get('data', {}).get('abuseConfidenceScore') if abuse.get('raw') else 0,
            'abuse_country': (abuse.get('raw') or {}).get('data', {}).get('country') if abuse.get('raw') else None,
            'proxy_detected': None,
            'proxy_confidence': None,
            'proxy_score': 0,
            'proxy_reasons': [],
            'vt_configured': vt.get('configured', False),
            'vt_cached': vt.get('cached', False) if isinstance(vt, dict) else False,
            'vt_positives': 0,
            'vt_summary': 'Not Configured' if not vt.get('configured') else 'N/A',
            'urlhaus_summary': 'Not Checked',
            'phishing_summary': 'Not Reported',
            'otx_summary': None,
            'raw_json': {}
        }

        if tls.get('ok') and tls.get('cert'):
            cert = tls.get('cert')
            report['tls_issuer'] = cert.get('issuer')
            report['tls_valid_until'] = cert.get('notAfter')

        try:
            if vt.get('raw'):
                last_stats = vt['raw'].get('data', {}).get('attributes', {}).get('last_analysis_stats', {})
                positives = int(last_stats.get('malicious', 0)) + int(last_stats.get('suspicious', 0))
                report['vt_positives'] = positives
                report['vt_summary'] = f"{positives} positives" if positives else "No positives"
        except Exception:
            pass

        try:
            if urlhaus.get('raw'):
                j = urlhaus['raw']
                if isinstance(j, dict) and j.get('query_status') == 'ok':
                    report['urlhaus_summary'] = 'Suspicious'
                else:
                    report['urlhaus_summary'] = 'Not Suspicious'
            elif urlhaus.get('status') == 200 and urlhaus.get('text'):
                report['urlhaus_summary'] = 'Unknown'
        except Exception:
            report['urlhaus_summary'] = 'Not Checked'

        if otx.get('checked'):
            report['otx_summary'] = f"Pulses: {otx.get('pulse_count', 0)}"
        else:
            report['otx_summary'] = f"OTX not checked: {otx.get('error')}"

        try:
            raw_proxy = proxy.get('raw') if proxy else None
            if isinstance(raw_proxy, dict) and ip in raw_proxy:
                info = raw_proxy.get(ip)
                if isinstance(info, dict):
                    if 'risk' in info:
                        report['proxy_score'] = int(info.get('risk', 0))
                    if 'type' in info:
                        report['proxy_reasons'].append(f"ProxyCheck detected type={info.get('type')}")
                    report['proxy_detected'] = info
            elif isinstance(raw_proxy, dict):
                report['proxy_detected'] = raw_proxy
        except Exception:
            pass

        detail_for_score = {
            'abuse_score': report.get('abuse_score', 0) or 0,
            'otx_pulse_count': otx.get('pulse_count', 0) if otx else 0,
            'vt_positives': report.get('vt_positives', 0) or 0,
            'proxy_score': report.get('proxy_score', 0) or 0,
            'headers_score': 0,
            'blacklisted': blacklisted
        }
        risk = compute_risk(detail_for_score)
        report['risk_score'] = risk['score']
        report['risk_reasons'] = risk['reasons']

        report['proxy_label'] = 'No'
        if report['proxy_score'] > 40:
            report['proxy_label'] = 'Proxy (high)'
        elif report['proxy_score'] > 10:
            report['proxy_label'] = 'Possible (low)'

        if not vt.get('configured'):
            report['vt_summary'] = 'VT not configured'

        try:
            db_save_history(domain, report)
        except Exception as e:
            print("history save error:", e)

        alert = {'domain': domain, 'score': report['risk_score'], 'reasons': report['risk_reasons']}
        alert_res = check_alert_and_notify(alert)
        if alert_res:
            alert_banner = f"ALERT: Domain flagged (score {alert_res['score']}). Reasons: {', '.join(alert_res['reasons'])}"
            flash(alert_banner, 'danger')

    ctx = {'domain': domain, 'report': report, 'report_json': json.dumps({
        'domain': report.get('domain'),
        'latitude': report.get('latitude'),
        'longitude': report.get('longitude'),
        'score': report.get('risk_score'),
        'vt_positives': report.get('vt_positives')
    }) if domain else None, 'alert_banner': alert_banner}

    return render_template_string(TEMPLATE, request=request, **ctx)

# compatibility route
@app.route('/report', methods=['GET'])
def report_compat():
    domain = request.args.get('domain') or request.args.get('url') or request.args.get('q') or request.args.get('host')
    if domain:
        return redirect(url_for('index', domain=domain))
    return redirect(url_for('index'))

@app.route('/history')
def history():
    rows = db_get_history(500)
    return render_template_string("""
    <html><body><h2>History</h2>
    <p><a href="/">Back</a></p>
    <ul>{% for r in rows %}<li>{{r.created_at}} — <a href="/?domain={{r.domain}}">{{r.domain}}</a></li>{% endfor %}</ul>
    </body></html>
    """, rows=rows)

@app.route('/map')
def map_full():
    rows = db_get_history(500)
    points = []
    for r in rows:
        d = r['data']
        if d and d.get('latitude') and d.get('longitude'):
            points.append({'domain': r['domain'], 'lat': d['latitude'], 'lon': d['longitude'], 'score': d.get('risk_score', 0)})

    # Build HTML map page
    return render_template_string("""
    <!doctype html>
    <html>
    <head>
      <meta charset="utf-8">
      <title>Full Map View</title>
      <link rel="stylesheet" href="https://unpkg.com/leaflet@1.9.3/dist/leaflet.css" />
      <script src="https://unpkg.com/leaflet@1.9.3/dist/leaflet.js"></script>
      <style>
        body { margin:0; padding:0; }
        #map { height: 100vh; width: 100vw; }
      </style>
    </head>
    <body>
      <div id="map"></div>
      <script>
        const points = {{ points|tojson }};
        const map = L.map('map').setView([20, 0], 2);
        L.tileLayer('https://{s}.tile.openstreetmap.org/{z}/{x}/{y}.png', {
          maxZoom: 18
        }).addTo(map);
        points.forEach(p => {
          if (p.lat && p.lon) {
            const marker = L.marker([p.lat, p.lon]).addTo(map);
            marker.bindPopup(`<b>${p.domain}</b><br>Risk Score: ${p.score}`);
          }
        });
      </script>
    </body>
    </html>
    """, points=points)


@app.route('/blacklist', methods=['GET', 'POST'])
def manage_blacklist():
    if request.method == 'POST':
        domain = request.form.get('domain','').strip()
        note = request.form.get('note','').strip()
        if domain:
            db_add_blacklist(domain, note)
            flash('Added to blacklist: '+domain, 'info')
            return redirect(url_for('manage_blacklist'))
    rows = db_get_blacklist()
    return render_template_string("""
    <html><body>
    <h2>Manage Blacklist</h2>
    <form method="post"><input name="domain" placeholder="domain" required/><input name="note" placeholder="note"/><button>Block</button></form>
    <ul>{% for r in rows %}<li>{{r.domain}} - {{r.note}} ({{r.added_at}})</li>{% endfor %}</ul>
    <p><a href="/">Back</a></p>
    </body></html>
    """, rows=rows)

@app.route('/export_csv')
def export_csv():
    rows = db_get_history(2000)
    import io, csv
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(['id','domain','created_at','risk','data_json'])
    for r in rows:
        w.writerow([r['id'], r['domain'], r['created_at'], r['data'].get('risk_score',''), json.dumps(r['data'])])
    return buf.getvalue(), 200, {'Content-Type': 'text/csv', 'Content-Disposition': 'attachment; filename=history.csv'}

@app.route('/alerts')
def alerts():
    conn = sqlite3.connect(DATABASE)
    c = conn.cursor()
    c.execute('SELECT id,domain,score,reasons,sent_at,via FROM alerts ORDER BY id DESC LIMIT 500')
    rows = c.fetchall()
    conn.close()
    return render_template_string("""
    <html><body><h2>Recent Alerts</h2><table border=1 cellpadding=6><tr><th>ID</th><th>Domain</th><th>Score</th><th>Reasons</th><th>Sent At</th><th>Via</th></tr>
    {% for r in rows %}<tr><td>{{r[0]}}</td><td>{{r[1]}}</td><td>{{r[2]}}</td><td>{{r[3]}}</td><td>{{r[4]}}</td><td>{{r[5]}}</td></tr>{% endfor %}
    </table><p><a href="/">Back</a></p></body></html>
    """, rows=rows)

@app.route('/debug_fire_alert')
def debug_fire_alert():
    domain = request.args.get('domain','debug.example.com')
    try:
        score = int(request.args.get('score','95'))
    except:
        score = 95
    detail = {'domain': domain, 'score': score, 'reasons': ['debug:manual test']}
    res = check_alert_and_notify(detail)
    return jsonify({'ok': True, 'alert': res})

@app.route('/debug_otx')
def debug_otx():
    domain = request.args.get('domain','example.com')
    res = otx_lookup_domain(domain)
    return jsonify(res)

if __name__ == '__main__':
    print("Starting URL Risk Analyzer on http://127.0.0.1:5000")
    print("Config summary: VT:", bool(VT_API_KEY), "OTX:", bool(OTX_API_KEY), "SendGrid:", bool(SENDGRID_API_KEY), "Slack:", bool(SLACK_WEBHOOK_URL))
    try:
        for rule in app.url_map.iter_rules():
            print(rule)
    except Exception:
        pass
    app.run(debug=True, host='127.0.0.1', port=5000)
