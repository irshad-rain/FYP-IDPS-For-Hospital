"""Seed inventory; both web entry points use the authenticated operational app."""
ASSETS = [
 {"id":"WS-01","name":"Clinical workstation","ip":"10.10.10.10","zone":"Z1 Clinical workstations","tier":"B","criticality":0.7,"phi":True},
 {"id":"HIS-01","name":"Hospital information system","ip":"10.10.20.10","zone":"Z2 Clinical systems","tier":"B","criticality":0.7,"phi":True},
 {"id":"PACS-01","name":"Orthanc PACS test node","ip":"10.10.20.20","zone":"Z2 Clinical systems","tier":"B","criticality":0.7,"phi":True},
 {"id":"IOMT-01","name":"Simulated patient monitor","ip":"10.10.30.10","zone":"Z3 Medical devices","tier":"A","criticality":1.0,"phi":False},
 {"id":"ADMIN-01","name":"Administration workstation","ip":"10.10.40.10","zone":"Z4 Admin and guest","tier":"C","criticality":0.4,"phi":False},
 {"id":"SENSOR-01","name":"Security sensor and dashboard","ip":"10.10.50.10","zone":"Z5 Security management","tier":"C","criticality":0.4,"phi":False},
]

if __name__ == '__main__':
    from operational import app
    app.run(host='127.0.0.1', port=5000)
