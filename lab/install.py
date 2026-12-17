import os,json,subprocess,shutil,pathlib,yaml
R=pathlib.Path('/home/vboxuser/fyp-idps'); L=R/'lab';D=R/'data'
def run(*args):subprocess.run(args,check=True)
for d in [D,D/'suricata',D/'zeek',D/'pacs',D/'reports']:
 d.mkdir(exist_ok=True);shutil.chown(d,user='vboxuser',group='vboxuser');d.chmod(0o750)
pathlib.Path('/opt/fyp-lab').mkdir(exist_ok=True)
shutil.copyfile(L/'network.sh','/opt/fyp-lab/network.sh');os.chmod('/opt/fyp-lab/network.sh',0o755)
def unit(name,body):pathlib.Path('/etc/systemd/system/'+name+'.service').write_text(body)
unit('fyp-network','''[Unit]
Description=Isolated five-zone FYP lab
Before=fyp-hms.service
[Service]
Type=oneshot
ExecStart=/bin/bash /opt/fyp-lab/network.sh
RemainAfterExit=yes
[Install]
WantedBy=multi-user.target
''')
run('systemctl','daemon-reload');run('systemctl','enable','--now','fyp-network')
for n in range(1,6):run('ip','netns','exec',f'fyp-z{n}','sysctl','-q','-w','net.ipv4.ip_unprivileged_port_start=0')
def service(name,cmd,ns=None,user=True,extra=''):
 if ns:cmd='/usr/sbin/ip netns exec '+ns+(' /usr/sbin/runuser -u vboxuser -- ' if user else ' ')+cmd
 unit(name,f'''[Unit]
Description=FYP {name}
After=fyp-network.service postgresql.service docker.service
Requires=fyp-network.service
[Service]
{'User=vboxuser' if user and not ns else ''}
WorkingDirectory={R}
ExecStart={cmd}
Restart=on-failure
RestartSec=3
{extra}
[Install]
WantedBy=multi-user.target
''')
service('fyp-hms',f'/usr/bin/python3 {L}/hms.py','fyp-z2')
service('fyp-clinical',f'/usr/bin/python3 {L}/clinical.py','fyp-z2')
for n in [1,3,4,5]:service(f'fyp-runner-z{n}',f'/usr/bin/python3 {L}/runner.py',f'fyp-z{n}',extra=f'Environment=FYP_ZONE={n}')
cfg=yaml.safe_load(pathlib.Path('/etc/suricata/suricata.yaml').read_text())
cfg['af-packet']=[{'interface':'r-z2','threads':1,'cluster-id':91,'cluster-type':'cluster_flow','defrag':True,'use-mmap':True,'tpacket-v3':True,'checksum-checks':False}]
cfg['default-log-dir']=str(D/'suricata');cfg['rule-files']=[str(L/'local.rules')]
cfg['outputs']=[{'eve-log':{'enabled':True,'filetype':'regular','filename':'eve.json','types':['alert','http','dns','flow','mqtt','stats']}}]
cfg.setdefault('stream',{})['checksum-validation']=False
(L/'suricata.yaml').write_text('%YAML 1.1\n---\n'+yaml.safe_dump(cfg))
service('fyp-suricata',f'/usr/bin/suricata -c {L}/suricata.yaml -S {L}/local.rules --af-packet -k none','fyp-router',False)
service('fyp-collector',f'/usr/bin/python3 {L}/collector.py')
service('fyp-zeek',f'/usr/bin/docker run --rm --name fyp-zeek --network none --cap-add SYS_ADMIN --cap-add NET_RAW --cap-add NET_ADMIN -v /run/netns:/netns:ro -v {D}/zeek:/logs -w /logs zeek/zeek:lts /usr/bin/nsenter --net=/netns/fyp-router /usr/local/zeek/bin/zeek -C -i r-z2 local LogAscii::use_json=T',user=False,extra='ExecStop=/usr/bin/docker stop fyp-zeek\nTimeoutStopSec=30')
pathlib.Path('/etc/mosquitto/fyp-lab.conf').write_text('listener 1883 10.10.20.30\nallow_anonymous true\npersistence false\nlog_dest stdout\n')
service('fyp-mqtt','/usr/sbin/mosquitto -c /etc/mosquitto/fyp-lab.conf','fyp-z2')
run('systemctl','daemon-reload');run('systemctl','enable','--now','fyp-hms')
import time
for _ in range(20):
 if (D/'hms-credentials.json').exists():break
 time.sleep(1)
c=json.loads((D/'hms-credentials.json').read_text())
(L/'orthanc.json').write_text(json.dumps({'Name':'FYP Synthetic PACS','StorageDirectory':str(D/'pacs'),'IndexDirectory':str(D/'pacs'),'DicomAet':'FYP_PACS','DicomPort':4242,'HttpPort':8042,'RemoteAccessAllowed':True,'AuthenticationEnabled':True,'RegisteredUsers':{c['username']:c['password']},'DicomAlwaysAllowStore':True,'DicomAlwaysAllowEcho':True}))
shutil.chown(L/'orthanc.json',user='vboxuser',group='vboxuser');(L/'orthanc.json').chmod(0o600)
service('fyp-pacs',f'/usr/sbin/Orthanc {L}/orthanc.json','fyp-z2')
run('suricata','-T','-c',str(L/'suricata.yaml'),'-S',str(L/'local.rules'))
run('systemctl','daemon-reload')
names=['fyp-clinical','fyp-mqtt','fyp-pacs','fyp-suricata','fyp-zeek','fyp-collector']+[f'fyp-runner-z{n}' for n in [1,3,4,5]]
run('systemctl','enable','--now',*names)
run('systemctl','restart','fyp-dashboard')
print('LAB_INSTALL_COMPLETE')
