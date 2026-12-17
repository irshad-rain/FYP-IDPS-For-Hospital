import os,json,secrets,datetime
from pathlib import Path
from flask import Flask,request,session,redirect,render_template_string,jsonify
import psycopg2
from psycopg2.extras import RealDictCursor
from werkzeug.security import generate_password_hash,check_password_hash
ROOT=Path('/home/vboxuser/fyp-idps'); DATA=ROOT/'data'; DATA.mkdir(exist_ok=True)
cred=DATA/'hms-credentials.json'
if not cred.exists():
 cred.write_text(json.dumps({'username':'admin','password':'admin','session_secret':secrets.token_hex(32)}));cred.chmod(0o600)
C=json.loads(cred.read_text()); PW=generate_password_hash(C['password'])
app=Flask(__name__);app.secret_key=C['session_secret'];app.config.update(SESSION_COOKIE_NAME='hms_session',SESSION_COOKIE_HTTPONLY=True,SESSION_COOKIE_SAMESITE='Strict')
def q(sql,args=()):
 with psycopg2.connect(dbname='fyp_idps',user='vboxuser',host='/var/run/postgresql') as c:
  with c.cursor(cursor_factory=RealDictCursor) as cur:
   cur.execute(sql,args);return cur.fetchall() if cur.description else []
q('CREATE TABLE IF NOT EXISTS hms_patients(id serial PRIMARY KEY, name text NOT NULL, dob date NOT NULL, sex text NOT NULL)')
q('CREATE TABLE IF NOT EXISTS hms_appointments(id serial PRIMARY KEY, patient_id int REFERENCES hms_patients, scheduled text NOT NULL, department text NOT NULL)')
q('CREATE TABLE IF NOT EXISTS hms_encounters(id serial PRIMARY KEY, patient_id int REFERENCES hms_patients, note text NOT NULL, created timestamptz DEFAULT now())')
if not q('SELECT id FROM hms_patients LIMIT 1'):
 for n in range(1,6):q('INSERT INTO hms_patients(name,dob,sex) VALUES (%s,%s,%s)',(f'SYNTHETIC Patient {n:03}','2000-01-01','unknown'))
def event(kind,extra={}):
 with (DATA/'hms-events.jsonl').open('a') as f:f.write(json.dumps({'time':datetime.datetime.now(datetime.timezone.utc).isoformat(),'kind':kind,'src_ip':request.remote_addr,'dest_ip':'10.10.20.10',**extra})+'\n')
@app.before_request
def auth():
 if request.path not in ['/login','/health','/fhir/metadata'] and not session.get('user'):return redirect('/login')
 if request.method=='POST' and request.path!='/login' and request.form.get('csrf')!=session.get('csrf'):return 'Invalid CSRF token',403
@app.route('/login',methods=['GET','POST'])
def login():
 if request.method=='POST':
  if request.form.get('username')==C['username'] and check_password_hash(PW,request.form.get('password','')):
   session.clear();session.update(user=C['username'],csrf=secrets.token_hex(24));event('auth_success');return redirect('/')
  event('auth_failure');return render_template_string(LOGIN,error='Invalid lab credentials'),401
 return render_template_string(LOGIN,error='')
@app.get('/health')
def health():return jsonify(status='ok',synthetic_only=True,patients=q('SELECT count(*) AS n FROM hms_patients')[0]['n'])
@app.get('/fhir/metadata')
def metadata():return jsonify(resourceType='CapabilityStatement',status='draft',kind='instance',fhirVersion='4.0.1',format=['json'],description='Minimal synthetic FHIR test endpoint, not a complete FHIR server')
@app.get('/fhir/Patient')
def patients_api():return jsonify(resourceType='Bundle',type='collection',entry=[{'resource':{'resourceType':'Patient','id':str(p['id']),'name':[{'text':p['name']}],'birthDate':str(p['dob'])}} for p in q('SELECT * FROM hms_patients')])
@app.get('/lab/export')
def bulk_export():
 event('synthetic_bulk_export')
 return jsonify(synthetic=True,patients=[{'id':f'SYN-{n:05}','name':f'SYNTHETIC Patient {n}','note':'Generated test data, no real medical information.'} for n in range(2000)])
@app.route('/',methods=['GET','POST'])
def home():
 if request.method=='POST':
  action=request.form['action']
  if action=='patient':
   name=request.form['name'].strip()[:100]
   if not name.startswith('SYNTHETIC '):name='SYNTHETIC '+name
   dob=datetime.date.fromisoformat(request.form['dob'])
   q('INSERT INTO hms_patients(name,dob,sex) VALUES (%s,%s,%s)',(name,dob,request.form.get('sex','unknown')))
  elif action=='appointment':q('INSERT INTO hms_appointments(patient_id,scheduled,department) VALUES (%s,%s,%s)',(int(request.form['patient']),request.form['scheduled'][:100],request.form['department'][:100]))
  elif action=='encounter':q('INSERT INTO hms_encounters(patient_id,note) VALUES (%s,%s)',(int(request.form['patient']),request.form['note'][:2000]))
  else:return 'Invalid action',400
  event('clinical_workflow',{'action':action});return redirect('/')
 return render_template_string(PAGE,patients=q('SELECT * FROM hms_patients ORDER BY id'),appointments=q('SELECT a.*,p.name FROM hms_appointments a JOIN hms_patients p ON p.id=a.patient_id ORDER BY a.id DESC'),encounters=q('SELECT e.*,p.name FROM hms_encounters e JOIN hms_patients p ON p.id=e.patient_id ORDER BY e.id DESC'),csrf=session['csrf'])
STYLE='<style>body{font:16px system-ui;background:#eef4f7;color:#163047;max-width:1100px;margin:30px auto;padding:20px}section{background:white;padding:22px;margin:16px 0;border-radius:12px}input,select,button,textarea{font:inherit;padding:9px;margin:5px;border:1px solid #abc;border-radius:6px}button{background:#12665f;color:white;cursor:pointer}table{width:100%;border-collapse:collapse}td,th{text-align:left;padding:10px;border-bottom:1px solid #ddd}h1{color:#12665f}.notice{background:#ffe9b2;padding:12px}</style>'
LOGIN=STYLE+'<h1>Hospital Lab</h1><p class="notice">Synthetic clinical test environment — no real patient information.</p><section><h2>Clinician sign in</h2><form method="post"><input name="username" placeholder="Username" required><input name="password" type="password" placeholder="Password" required><button>Sign in</button></form><p>{{error}}</p></section>'
PAGE=STYLE+'''<h1>Hospital Lab · Clinical workspace</h1><p class="notice">Synthetic data only · Initial HMS prototype for IDPS testing</p><section><h2>Patient register</h2><table><tr><th>ID</th><th>Name</th><th>Date of birth</th></tr>{% for p in patients %}<tr><td>{{p.id}}</td><td>{{p.name}}</td><td>{{p.dob}}</td></tr>{% endfor %}</table><form method="post"><input type="hidden" name="csrf" value="{{csrf}}"><input type="hidden" name="action" value="patient"><input name="name" placeholder="Synthetic patient name" required><input name="dob" type="date" required><button>Register patient</button></form></section><section><h2>Appointments</h2><form method="post"><input type="hidden" name="csrf" value="{{csrf}}"><input type="hidden" name="action" value="appointment"><select name="patient">{% for p in patients %}<option value="{{p.id}}">{{p.name}}</option>{% endfor %}</select><input name="scheduled" type="datetime-local" required><input name="department" placeholder="Department" required><button>Book appointment</button></form><table>{% for a in appointments %}<tr><td>{{a.name}}</td><td>{{a.scheduled}}</td><td>{{a.department}}</td></tr>{% endfor %}</table></section><section><h2>Clinical encounters</h2><form method="post"><input type="hidden" name="csrf" value="{{csrf}}"><input type="hidden" name="action" value="encounter"><select name="patient">{% for p in patients %}<option value="{{p.id}}">{{p.name}}</option>{% endfor %}</select><textarea name="note" placeholder="Synthetic observation" required></textarea><button>Save encounter</button></form><table>{% for e in encounters %}<tr><td>{{e.name}}</td><td>{{e.note}}</td><td>{{e.created}}</td></tr>{% endfor %}</table></section>'''
app.run(host='10.10.20.10',port=8080)
