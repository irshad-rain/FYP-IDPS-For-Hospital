from decimal import Decimal,ROUND_HALF_UP
from psycopg2.extras import Json
SCENARIOS={9900101:('S1','T1046',.5),9900102:('S2','T1110',.7),9900103:('S3','T1021.002',.7),9900104:('S4','T1048',.9),9900105:('S5','T1200',.6),9900106:('S6','Policy',.6),9900107:('S7','Anomaly',.6)}
def enrich(e,kind,corroborated=False):
 from operational import query
 assets=[r['data'] for r in query('SELECT data FROM assets')];alert=e.get('alert',{});sid=alert.get('signature_id')
 src=str(e.get('src_ip','unknown'));dst=str(e.get('dest_ip','unknown'))
 if sid in [9900102,9900104]:src,dst=dst,src
 a=next((a for a in assets if a['ip']==dst),None);source=next((a for a in assets if a['ip']==src),None)
 scenario,attack,T=SCENARIOS.get(sid,('Unmapped','Unmapped',{1:1,2:.7,3:.5,4:.3}.get(int(alert.get('severity',3)),.5)))
 forbidden=src.startswith('10.10.40.') and dst.startswith('10.10.20.') or sid in [9900105,9900106]
 factors={'T':T,'C':1 if corroborated else .5,'A':a['criticality'] if a else 0,'Z':int(forbidden),'D':int(bool(a and a.get('phi')))}
 risk=int((100*sum(Decimal(str(factors[k]))*Decimal(w) for k,w in zip('TCAZD',['.30','.20','.25','.15','.10']))).quantize(Decimal('1'),rounding=ROUND_HALF_UP))
 return {'title':str(alert.get('signature','Imported alert'))[:300],'source':src,'destination':dst,'asset':a['id'] if a else None,'tier':a['tier'] if a else 'Unknown','source_tier':source['tier'] if source else 'Unknown','risk':risk,'origin':kind,'scenario':scenario,'attack':attack,'evidence':e,'factors':factors,'corroborated':corroborated,'limits':'Lab draft. S3 is port-level precursor; S4 is volume-policy candidate; S7 uses a fixed threshold, not a learned baseline. An alert is not proof of compromise.'}
def ingest(e,kind):
 from operational import query
 return query('INSERT INTO incidents(data) VALUES (%s) RETURNING id',(Json(enrich(e,kind)),),True)['id']
