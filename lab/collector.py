"""Durable EVE/Zeek ingestion. Original evidence retained; duplicate lines ignored."""
import sys,time,json,hashlib,datetime,traceback
from pathlib import Path
sys.path.insert(0,'/home/vboxuser/fyp-idps/app')
from operational import query,ingest
from psycopg2.extras import Json
ROOT=Path('/home/vboxuser/fyp-idps/data')
query('CREATE TABLE IF NOT EXISTS sensor_events (key text PRIMARY KEY, sensor text NOT NULL, created timestamptz DEFAULT now(), evidence jsonb NOT NULL)')
query('CREATE TABLE IF NOT EXISTS sensor_offsets (path text PRIMARY KEY, inode bigint, offset_bytes bigint)')
def lines(path,sensor):
 if not path.exists():return
 st=path.stat();saved=query('SELECT * FROM sensor_offsets WHERE path=%s',(str(path),),True)
 offset=saved['offset_bytes'] if saved and saved['inode']==st.st_ino and saved['offset_bytes']<=st.st_size else 0
 with path.open('rb') as f:
  f.seek(offset)
  for _ in range(2000):
   line=f.readline()
   if not line or not line.endswith(b'\n'):break
   try:e=json.loads(line)
   except (ValueError,UnicodeDecodeError):continue
   key=hashlib.sha256(sensor.encode()+line).hexdigest()
   inserted=query('INSERT INTO sensor_events(key,sensor,evidence) VALUES (%s,%s,%s) ON CONFLICT DO NOTHING RETURNING key',(key,sensor,Json(e)))
   if inserted and sensor=='suricata' and e.get('event_type')=='alert':ingest(e,'suricata-live')
   offset=f.tell()
 query('INSERT INTO sensor_offsets VALUES (%s,%s,%s) ON CONFLICT(path) DO UPDATE SET inode=excluded.inode,offset_bytes=excluded.offset_bytes',(str(path),st.st_ino,offset))
def corroborate():
 # Independent Zeek confirmation only for precisely implemented S1/S2/S4 conditions.
 rows=query("SELECT id,data FROM incidents WHERE data->>'origin'='suricata-live' AND COALESCE(data->>'corroborated','false')='false' ORDER BY id DESC LIMIT 100")
 zeek=query("SELECT evidence FROM sensor_events WHERE sensor='zeek-conn' ORDER BY created DESC LIMIT 3000")
 http=query("SELECT evidence FROM sensor_events WHERE sensor='zeek-http' ORDER BY created DESC LIMIT 1000")
 for row in rows:
  d=row['data'];sid=d['evidence'].get('alert',{}).get('signature_id');ts=d['evidence'].get('timestamp')
  if not ts:continue
  try:when=datetime.datetime.fromisoformat(ts).timestamp()
  except ValueError:continue
  src=d['source'];dst=d['destination'];matches=[]
  candidates=[x['evidence'] for x in (http if sid==9900102 else zeek) if abs(float(x['evidence'].get('ts',0))-when)<35 and x['evidence'].get('id.orig_h')==src and x['evidence'].get('id.resp_h')==dst]
  if sid==9900101 and len({x.get('id.resp_p') for x in candidates if abs(float(x.get('ts',0))-when)<=10})>=12:matches=candidates
  if sid==9900102 and len([x for x in candidates if x.get('status_code')==401])>=5:matches=[x for x in candidates if x.get('status_code')==401]
  if sid==9900104:matches=[x for x in candidates if int(x.get('resp_bytes',0))>65536]
  if matches:
   from lab_engine import enrich
   d=enrich(d['evidence'],d['origin'],True);d['zeek_evidence']=matches[:25]
   query('UPDATE incidents SET data=%s WHERE id=%s',(Json(d),row['id']))
while True:
 try:
  lines(ROOT/'suricata/eve.json','suricata')
  for name in ['conn','http','dns','mqtt_publish','notice']:lines(ROOT/f'zeek/{name}.log','zeek-'+name.replace('_','-'))
  corroborate()
  (ROOT/'collector-health.json').write_text(json.dumps({'heartbeat':time.time(),'status':'running','suricata_events':query("SELECT count(*) n FROM sensor_events WHERE sensor='suricata'",one=True)['n'],'zeek_events':query("SELECT count(*) n FROM sensor_events WHERE sensor LIKE 'zeek-%'",one=True)['n']}))
 except Exception:traceback.print_exc()
 time.sleep(2)
