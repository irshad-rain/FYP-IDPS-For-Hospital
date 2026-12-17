import json,time,subprocess,urllib.request
from pathlib import Path
from flask import request,jsonify
ROOT=Path('/home/vboxuser/fyp-idps/data')
SCENARIOS={'dicom':(1,'DICOM synthetic image upload'),'scan':(4,'S1 Service discovery'),'login':(4,'S2 Repeated failed logins'),'smb':(4,'S3 SMB-port precursor'),'bulk':(4,'S4 Bulk synthetic export'),'unknown':(3,'S5 Unknown IoMT address'),'hl7':(4,'S6 Unapproved HL7 sender'),'mqtt':(3,'S7 MQTT rate burst'),'benign-hl7':(1,'Approved HL7 sender'),'benign-mqtt':(3,'Normal MQTT rate')}
def health():
 try:
  d=json.loads((ROOT/'collector-health.json').read_text());age=round(time.time()-d['heartbeat'],1)
 except (OSError,ValueError):d={};age=None
 return {'database':'PostgreSQL connected','sensor':f'Live Suricata + Zeek; collector age {age}s; {d.get("suricata_events",0)} EVE events and {d.get("zeek_events",0)} Zeek records','enforcement':'decision recording only; no firewall blocks','collector_fresh':age is not None and age<15}
def register(app,query,audit):
 @app.get('/api/lab/status')
 def status():
  names=['fyp-network','fyp-hms','fyp-clinical','fyp-mqtt','fyp-pacs','fyp-suricata','fyp-zeek','fyp-collector']
  p=subprocess.run(['systemctl','is-active',*names],capture_output=True,text=True,timeout=5)
  result=dict(zip(names,p.stdout.splitlines()))
  return jsonify(services=result,health=health(),scenarios={k:v[1] for k,v in SCENARIOS.items()},recent_events=query('SELECT sensor,created,evidence FROM sensor_events ORDER BY created DESC LIMIT 10'))
 @app.post('/api/lab/run')
 def run():
  name=request.get_json().get('scenario')
  if name not in SCENARIOS:raise ValueError('Choose a fixed lab scenario')
  zone,title=SCENARIOS[name];url=f'http://10.10.{zone*10}.10:9090/run/{name}'
  req=urllib.request.Request(url,data=b'{}',headers={'Content-Type':'application/json'})
  # A proxy must never route these isolated-lab requests outside the VM.
  with urllib.request.build_opener(urllib.request.ProxyHandler({})).open(req,timeout=35) as response:result=json.load(response)
  audit('lab scenario',{'scenario':name,'result':result,'target_scope':'isolated 10.10.0.0/16'})
  return jsonify(ok=True,result=result)
 @app.post('/api/lab/credentials')
 def credentials():
  c=json.loads((ROOT/'hms-credentials.json').read_text());audit('lab credentials viewed',{'actor':'local SSH operator'})
  return jsonify(username=c['username'],password=c['password'])
