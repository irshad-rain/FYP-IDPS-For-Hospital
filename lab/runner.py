"""Constrained lab traffic generator. Fixed endpoints; no arbitrary target or commands."""
import socket,time,json,threading,urllib.request,urllib.parse,http.cookiejar
from pathlib import Path
from flask import Flask,request,jsonify
ROOT=Path('/home/vboxuser/fyp-idps');ZONE=__import__('os').environ.get('FYP_ZONE','4')
app=Flask(__name__);lock=threading.Lock()
def connect(port,host='10.10.20.10',source=None,payload=None):
 s=socket.socket();s.settimeout(2)
 if source:s.bind((source,0))
 try:
  s.connect((host,port))
  if payload:s.sendall(payload);return s.recv(4096).decode(errors='replace')
 except (OSError,TimeoutError):pass
 finally:s.close()
def run(name):
 if name=='scan':
  for p in range(8100,8120):connect(p)
  return {'attempted_ports':20,'target':'10.10.20.10','note':'TCP connect only; closed ports expected'}
 if name=='login':
  for n in range(7):
   req=urllib.request.Request('http://10.10.20.10:8080/login',data=b'username=nonexistent-lab-user&password=deliberately-wrong')
   try:urllib.request.urlopen(req,timeout=5)
   except urllib.error.HTTPError as e:
    if e.code!=401:raise
  return {'failed_logins':7}
 if name=='hl7' or name=='benign-hl7':
  ack=connect(2575,payload=b'\x0bMSH|^~\\&|LAB|SYNTHETIC|HMS|LAB|20261204000000||ADT^A01|LAB001|P|2.5\rPID|1||SYN001||SYNTHETIC^PATIENT\r\x1c\r')
  return {'mllp_ack':ack,'synthetic_only':True}
 if name=='smb':
  for n in range(5):connect(445);time.sleep(.15)
  return {'connections':5,'note':'Port-level precursor only; no SMB exploit or credentials'}
 if name=='bulk':
  creds=json.loads((ROOT/'data/hms-credentials.json').read_text());op=urllib.request.build_opener(urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))
  op.open(urllib.request.Request('http://10.10.20.10:8080/login',data=urllib.parse.urlencode({'username':creds['username'],'password':creds['password']}).encode()),timeout=5).read()
  b=op.open('http://10.10.20.10:8080/lab/export',timeout=10).read()
  return {'bytes_received':len(b),'note':'Generated synthetic export; stays inside isolated lab'}
 if name=='unknown':connect(8080,source='10.10.30.99',payload=b'GET /health HTTP/1.0\r\nHost: lab\r\n\r\n');return {'source':'10.10.30.99'}
 if name in ['mqtt','benign-mqtt']:
  import paho.mqtt.client as mqtt
  c=mqtt.Client(mqtt.CallbackAPIVersion.VERSION2,client_id='SYNTHETIC-MONITOR');c.connect('10.10.20.30',1883);c.loop_start()
  count=40 if name=='mqtt' else 3
  for n in range(count):c.publish('telemetry/SYNTHETIC-MONITOR',json.dumps({'synthetic':True,'heart_rate':70+n%4}),qos=1).wait_for_publish(timeout=3);time.sleep(.035 if name=='mqtt' else 1)
  c.disconnect();c.loop_stop();return {'messages':count}
 if name=='health':
  return json.load(urllib.request.urlopen('http://10.10.20.10:8080/health',timeout=3))
 if name=='dicom':
  import subprocess
  from pydicom.dataset import FileDataset,FileMetaDataset
  from pydicom.uid import generate_uid,SecondaryCaptureImageStorage,ExplicitVRLittleEndian
  meta=FileMetaDataset();meta.MediaStorageSOPClassUID=SecondaryCaptureImageStorage;meta.MediaStorageSOPInstanceUID=generate_uid();meta.TransferSyntaxUID=ExplicitVRLittleEndian
  path=ROOT/'data/synthetic-phantom.dcm';ds=FileDataset(str(path),{},file_meta=meta,preamble=b'\0'*128)
  ds.SOPClassUID=meta.MediaStorageSOPClassUID;ds.SOPInstanceUID=meta.MediaStorageSOPInstanceUID;ds.PatientName='SYNTHETIC^PHANTOM';ds.PatientID='SYN-PHANTOM-001';ds.StudyInstanceUID=generate_uid();ds.SeriesInstanceUID=generate_uid();ds.Modality='OT';ds.Rows=32;ds.Columns=32;ds.SamplesPerPixel=1;ds.PhotometricInterpretation='MONOCHROME2';ds.BitsAllocated=8;ds.BitsStored=8;ds.HighBit=7;ds.PixelRepresentation=0;ds.PixelData=bytes(range(256))*4;ds.is_little_endian=True;ds.is_implicit_VR=False;ds.save_as(str(path),write_like_original=False)
  p=subprocess.run(['storescu','-aec','FYP_PACS','10.10.20.20','4242',str(path)],capture_output=True,text=True,timeout=15)
  if p.returncode:raise ValueError(p.stderr[-1500:])
  return {'dicom_store':'success','patient':'SYNTHETIC^PHANTOM','sop_instance_uid':str(ds.SOPInstanceUID)}
 raise ValueError('Unknown lab scenario')
@app.post('/run/<name>')
def execute(name):
 if request.remote_addr!='10.255.250.1':return jsonify(error='Host-only lab control'),403
 allowed={'4':['scan','login','hl7','smb','bulk','health'],'3':['unknown','mqtt','benign-mqtt'],'1':['benign-hl7','health','dicom'],'5':['health']}[ZONE]
 if name not in allowed:return jsonify(error='Scenario not available in this zone'),400
 if not lock.acquire(blocking=False):return jsonify(error='Scenario already running'),409
 try:
  result=run(name)
  with (ROOT/'data/ground-truth.jsonl').open('a') as f:f.write(json.dumps({'time':time.time(),'zone':ZONE,'scenario':name,'result':result})+'\n')
  return jsonify(result)
 except Exception as e:return jsonify(error=str(e)),500
 finally:lock.release()
app.run(host='10.10.'+str(int(ZONE)*10)+'.10',port=9090)
