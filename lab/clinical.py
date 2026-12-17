import socketserver,threading,json,datetime
from pathlib import Path
LOG=Path('/home/vboxuser/fyp-idps/data/clinical-events.jsonl')
class MLLP(socketserver.BaseRequestHandler):
 def handle(self):
  self.request.settimeout(5);buf=b''
  while b'\x1c\r' not in buf and len(buf)<65536:
   b=self.request.recv(4096)
   if not b:break
   buf+=b
  valid=buf.startswith(b'\x0bMSH|') and b'\x1c\r' in buf
  with LOG.open('a') as f:f.write(json.dumps({'kind':'hl7_received','src_ip':self.client_address[0],'valid_mllp':valid,'bytes':len(buf),'time':datetime.datetime.now(datetime.timezone.utc).isoformat()})+'\n')
  code='AA' if valid else 'AE'
  self.request.sendall(('\x0bMSH|^~\\&|LAB|HMS|||20261204000000||ACK|ACK001|P|2.5\rMSA|'+code+'|LAB001\r\x1c\r').encode())
class PortStub(socketserver.BaseRequestHandler):
 def handle(self): self.request.close()
class Server(socketserver.ThreadingTCPServer):allow_reuse_address=True;daemon_threads=True
for port,handler in [(2575,MLLP),(445,PortStub)]:
 server=Server(('10.10.20.10',port),handler)
 threading.Thread(target=server.serve_forever,daemon=True).start()
threading.Event().wait()
