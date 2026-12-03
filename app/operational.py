import json, math, ipaddress, secrets, re
from pathlib import Path
import psycopg2
from psycopg2.extras import RealDictCursor, Json
from flask import Flask, request, jsonify, send_file, session
from app import ASSETS
app=Flask(__name__)
p=Path(__file__).parent/'session.key'
if not p.exists(): p.write_text(secrets.token_hex(32)); p.chmod(0o600)
app.secret_key=p.read_text()
app.config.update(SESSION_COOKIE_HTTPONLY=True,SESSION_COOKIE_SAMESITE='Strict',MAX_CONTENT_LENGTH=2000000)
def db(): return psycopg2.connect(dbname='fyp_idps',user='vboxuser',host='/var/run/postgresql')
def query(sql,args=(),one=False):
 with db() as c:
  with c.cursor(cursor_factory=RealDictCursor) as cur:
   cur.execute(sql,args) if args else cur.execute(sql)
   return (cur.fetchone() if one else cur.fetchall()) if cur.description else []
query('CREATE TABLE IF NOT EXISTS assets (id text PRIMARY KEY, data jsonb NOT NULL)')
query('CREATE TABLE IF NOT EXISTS incidents (id bigserial PRIMARY KEY, created timestamptz DEFAULT now(), data jsonb NOT NULL, status text DEFAULT \'new\')')
query('CREATE TABLE IF NOT EXISTS audit (id bigserial PRIMARY KEY, created timestamptz DEFAULT now(), action text NOT NULL, detail jsonb NOT NULL)')
for a in ASSETS: query('INSERT INTO assets VALUES (%s,%s) ON CONFLICT DO NOTHING',(a['id'],Json(a)))
def audit(action,detail): query('INSERT INTO audit(action,detail) VALUES (%s,%s)',(action,Json(detail)))
@app.before_request
def protect():
 if request.method!='GET' and (not session.get('csrf') or request.headers.get('X-CSRF-Token')!=session.get('csrf')): return jsonify(error='Refresh the dashboard to authenticate this action'),403
@app.errorhandler(Exception)
def error(e):
 app.logger.exception('Request failed')
 return jsonify(error=str(e) if isinstance(e,ValueError) else 'Request failed; check server log'),400 if isinstance(e,ValueError) else 500
@app.get('/')
def index(): return send_file(Path(__file__).parent/'dashboard.html')
@app.get('/api/state')
def state():
 session.setdefault('csrf',secrets.token_hex(24))
 return jsonify(csrf=session['csrf'],assets=[r['data'] for r in query('SELECT data FROM assets ORDER BY id')],incidents=query('SELECT * FROM incidents ORDER BY id DESC LIMIT 500'),audit=query('SELECT * FROM audit ORDER BY id DESC LIMIT 100'),health=lab_health())
@app.post('/api/assets')
def asset():
 a=request.get_json(); required=['id','name','ip','zone','tier']
 if any(not str(a.get(k,'')).strip() for k in required): raise ValueError('Complete all asset fields')
 if not re.fullmatch(r'[A-Za-z0-9_-]{1,80}',a['id']): raise ValueError('Asset ID must use letters, numbers, hyphens or underscores')
 ipaddress.ip_address(a['ip'])
 if a['tier'] not in ['A','B','C']: raise ValueError('Invalid safety tier')
 a={k:str(a[k])[:150] for k in required}|{'phi':bool(a.get('phi')),'criticality':{'A':1,'B':.7,'C':.4}[a['tier']]}
 query('INSERT INTO assets VALUES (%s,%s) ON CONFLICT(id) DO UPDATE SET data=excluded.data',(a['id'],Json(a))); audit('asset saved',a)
 return jsonify(ok=True)
def ingest(e,kind):
 assets=[r['data'] for r in query('SELECT data FROM assets')]; a=next((a for a in assets if a['ip']==e.get('dest_ip')),None)
 alert=e.get('alert',{}); severity=int(alert.get('severity',3))
 if severity not in [1,2,3,4]: raise ValueError('Severity must be 1–4')
 t={1:1,2:.7,3:.5,4:.3}[severity]; risk=round(100*(.3*t+.2*.5+.25*(a['criticality'] if a else 0)+.1*int(a.get('phi',False) if a else False))+1e-8)
 d={'title':str(alert.get('signature','Imported event'))[:300],'source':str(e.get('src_ip','unknown')),'destination':str(e.get('dest_ip','unknown')),'asset':a['id'] if a else None,'tier':a['tier'] if a else 'Unknown','risk':risk,'origin':kind,'evidence':e,'factors':{'T':t,'C':.5,'A':a['criticality'] if a else 0,'Z':0,'D':int(a.get('phi',False)) if a else 0},'limits':'Single sensor; zone policy not evaluated. Unknown assets need registration.'}
 return query('INSERT INTO incidents(data) VALUES (%s) RETURNING id',(Json(d),),True)['id']
from lab_engine import ingest
from lab_routes import health as lab_health, register
register(app,query,audit)
@app.post('/api/import')
def import_events():
 body=request.get_json(); text=body.get('text',''); parsed=[json.loads(x) for x in text.splitlines() if x.strip()]
 if len(parsed)>500: raise ValueError('Maximum 500 events per import')
 events=[e for e in parsed if e.get('event_type')=='alert']
 for e in events:
  if not isinstance(e.get('alert'),dict) or int(e['alert'].get('severity',3)) not in [1,2,3,4]: raise ValueError('Invalid alert severity')
 ids=[ingest(e,'suricata-import') for e in events]; audit('EVE import',{'inserted':len(ids)})
 return jsonify(inserted=len(ids))
@app.post('/api/demo')
def demo():
 i=ingest({'event_type':'alert','src_ip':'10.10.40.25','dest_ip':'10.10.20.20','alert':{'signature':'LAB DEMO: scan threshold example','severity':2}},'synthetic-demo'); audit('synthetic example created',{'id':i}); return jsonify(id=i)
@app.post('/api/incidents/<int:i>/action')
def action(i):
 b=request.get_json(); act=b.get('action'); note=str(b.get('note','')).strip()[:2000]
 if act not in ['acknowledged','resolved','false-positive','approval-requested','approved-simulation','rejected']: raise ValueError('Invalid action')
 if not note: raise ValueError('A reason is required for the audit trail')
 row=query('SELECT * FROM incidents WHERE id=%s',(i,),True)
 if not row: raise ValueError('Incident not found')
 if act in ['approval-requested','approved-simulation'] and (row['data']['tier'] in ['A','Unknown'] or row['data'].get('source_tier')=='A'): raise ValueError('Tier A and unknown assets cannot enter the blocking workflow')
 if act=='approved-simulation' and row['status']!='approval-requested': raise ValueError('Request approval first')
 with db() as c:
  with c.cursor() as cur:
   cur.execute('UPDATE incidents SET status=%s WHERE id=%s',(act,i));cur.execute('INSERT INTO audit(action,detail) VALUES (%s,%s)',(act,Json({'incident':i,'reason':note,'actor':'local SSH operator','enforcement':'none'})))
 return jsonify(ok=True)
if __name__=='__main__': app.run(host='127.0.0.1',port=5000)
