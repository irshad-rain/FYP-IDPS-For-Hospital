from flask import Flask, jsonify, render_template_string
from datetime import datetime, timezone

app = Flask(__name__)
ASSETS = [
 {"id":"WS-01","name":"Clinical workstation","ip":"10.10.10.10","zone":"Z1 Clinical workstations","tier":"B","criticality":0.7,"phi":True},
 {"id":"HIS-01","name":"Hospital information system","ip":"10.10.20.10","zone":"Z2 Clinical systems","tier":"B","criticality":0.7,"phi":True},
 {"id":"PACS-01","name":"Orthanc PACS test node","ip":"10.10.20.20","zone":"Z2 Clinical systems","tier":"B","criticality":0.7,"phi":True},
 {"id":"IOMT-01","name":"Simulated patient monitor","ip":"10.10.30.10","zone":"Z3 Medical devices","tier":"A","criticality":1.0,"phi":False},
 {"id":"ADMIN-01","name":"Administration workstation","ip":"10.10.40.10","zone":"Z4 Admin and guest","tier":"C","criticality":0.4,"phi":False},
 {"id":"SENSOR-01","name":"Security sensor and dashboard","ip":"10.10.50.10","zone":"Z5 Security management","tier":"C","criticality":0.4,"phi":False},
]
INCIDENTS = [
 {"id":"DEMO-001","time":"Synthetic example","title":"Service discovery toward PACS","src":"10.10.40.25","asset":"PACS-01","scenario":"S1 / T1046","severity":0.5,"confidence":1.0,"zone_cross":True,"phi":True,"evidence":"Zeek connection fan-out + Suricata scan signature (demo record)"},
 {"id":"DEMO-002","time":"Synthetic example","title":"New SMB peer from workstation","src":"10.10.10.10","asset":"HIS-01","scenario":"S3 / T1021.002","severity":0.8,"confidence":0.5,"zone_cross":True,"phi":True,"evidence":"New destination on TCP/445 (demo record)"},
 {"id":"DEMO-003","time":"Synthetic example","title":"Unexpected MQTT rate from monitor","src":"10.10.30.10","asset":"IOMT-01","scenario":"S7 / behaviour change","severity":0.6,"confidence":0.5,"zone_cross":False,"phi":False,"evidence":"Message-rate deviation from provisional baseline (demo record)"},
]
def score(i, asset):
    a = asset['criticality']
    return round(100*(.30*i['severity']+.20*i['confidence']+.25*a+.15*int(i['zone_cross'])+.10*int(i['phi'])))
def action(i, asset, risk):
    if asset['tier']=='A': return 'Alert only; never auto-block a life-critical asset.'
    if asset['tier']=='B': return 'Analyst approval required; block source only if approved.'
    return 'Auto-block only if Critical and corroborated; 15-minute source block, logged and reversible.' if risk>=85 and i['confidence']==1 else 'Alert and review; no automatic action.'
PAGE = '''<!doctype html><html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta http-equiv="refresh" content="30"><title>Clinical IDPS | Lab dashboard</title><style>
:root{color-scheme:dark;--bg:#0b1220;--panel:#121d30;--line:#26344c;--ink:#e8eef8;--muted:#9eb0ca;--cyan:#55d6c2;--amber:#ffd166}*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--ink);font:15px/1.5 system-ui,Segoe UI,sans-serif}header{padding:26px clamp(18px,4vw,56px);border-bottom:1px solid var(--line);display:flex;justify-content:space-between;gap:20px;align-items:center}h1{font-size:25px;margin:0}h2{font-size:18px;margin:0 0 14px}.muted{color:var(--muted);font-size:13px}.pill{border:1px solid #704f16;color:var(--amber);border-radius:99px;padding:5px 10px;font-size:12px}main{max-width:1450px;margin:auto;padding:24px clamp(18px,4vw,56px)}.stats,.grid{display:grid;gap:14px}.stats{grid-template-columns:repeat(4,minmax(0,1fr));margin-bottom:20px}.grid{grid-template-columns:1.35fr 1fr}.card{background:var(--panel);border:1px solid var(--line);border-radius:14px;padding:18px;overflow:auto}.stat{font-size:27px;font-weight:700;color:var(--cyan)}table{width:100%;border-collapse:collapse;text-align:left;font-size:13px}th,td{padding:10px 9px;border-bottom:1px solid var(--line);vertical-align:top}th{color:var(--muted);font-weight:600;white-space:nowrap}.score{font-weight:700}.badge{border:1px solid var(--line);padding:2px 7px;border-radius:99px;white-space:nowrap}.tierA{color:#ff8f8f}.tierB{color:#ffd166}.tierC{color:#82e0aa}code{color:#a8c7fa}.note{padding:12px;border-left:3px solid var(--amber);background:#1b2638;color:var(--muted);font-size:13px;margin-top:16px}a{color:var(--cyan)}@media(max-width:850px){.grid{grid-template-columns:1fr}.stats{grid-template-columns:repeat(2,1fr)}}
</style></head><body><header><div><h1>Clinical Network IDPS</h1><div class="muted">FYP lab prototype · synthetic demo data · updated {{now}}</div></div><span class="pill">DEVELOPMENT · NO LIVE RESPONSE</span></header><main><div class="stats"><div class="card"><div class="muted">Simulated zones</div><div class="stat">5</div></div><div class="card"><div class="muted">Registered demo assets</div><div class="stat">{{assets|length}}</div></div><div class="card"><div class="muted">Illustrative incidents</div><div class="stat">{{incidents|length}}</div></div><div class="card"><div class="muted">Response posture</div><div class="stat" style="font-size:18px">Approval gated</div></div></div><div class="grid"><section class="card"><h2>Incident queue</h2><table><thead><tr><th>Incident / scenario</th><th>Asset</th><th>Risk</th><th>Recommended response</th></tr></thead><tbody>{% for x in incidents %}<tr><td><b>{{x.title}}</b><br><span class="muted">{{x.id}} · {{x.scenario}} · {{x.time}}</span><br><span class="muted">Source {{x.src}} · {{x.evidence}}</span></td><td>{{x.asset}}<br><span class="badge tier{{assetmap[x.asset].tier}}">Tier {{assetmap[x.asset].tier}}</span></td><td class="score">{{x.risk}}<br><span class="muted">{{x.band}}</span></td><td>{{x.action}}</td></tr>{% endfor %}</tbody></table><div class="note">Scores are transparent prototype examples, not validated clinical risk. Never connect automated blocking to real clinical systems.</div></section><section class="card"><h2>Asset register · v0.1</h2><table><thead><tr><th>ID / name</th><th>Address / zone</th><th>Safety</th><th>PHI</th></tr></thead><tbody>{% for a in assets %}<tr><td><b>{{a.id}}</b><br>{{a.name}}</td><td><code>{{a.ip}}</code><br><span class="muted">{{a.zone}}</span></td><td class="tier{{a.tier}}">Tier {{a.tier}}</td><td>{{'Yes' if a.phi else 'No'}}</td></tr>{% endfor %}</tbody></table></section></div><p class="muted">Risk = 100 × (0.30T + 0.20C + 0.25A + 0.15Z + 0.10D), matching proposal v1.0. <a href="/api/assets">Assets API</a> · <a href="/api/incidents">Incidents API</a></p></main></body></html>'''
@app.get('/')
def dashboard():
    assetmap={a['id']:a for a in ASSETS}; rows=[]
    for i in INCIDENTS:
        a=assetmap[i['asset']]; r=score(i,a); rows.append({**i,'risk':r,'band':'Critical' if r>=85 else 'High' if r>=70 else 'Medium' if r>=40 else 'Low','action':action(i,a,r)})
    return render_template_string(PAGE,assets=ASSETS,incidents=rows,assetmap=assetmap,now=datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M UTC'))
@app.get('/api/assets')
def assets(): return jsonify(ASSETS)
@app.get('/api/incidents')
def incidents(): return jsonify([{**i,'risk':score(i,next(a for a in ASSETS if a['id']==i['asset']))} for i in INCIDENTS])
if __name__=='__main__': app.run(host='127.0.0.1',port=5000)
