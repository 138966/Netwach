import ast
import copy
import hashlib
import http.client
import importlib.util
import json
from pathlib import Path
import sqlite3
import sys
import tempfile
import threading
import types

ROOT=Path(__file__).resolve().parent.parent
PACKAGE=ROOT/'python'
sys.path.insert(0,str(PACKAGE))
if sys.platform=='win32': sys.modules['fcntl']=types.ModuleType('fcntl')
sys.modules['numpy']=None
import netwatch_network as network
spec=importlib.util.spec_from_file_location('netwatch_test_host',PACKAGE/'netwatch_host.py')
h=importlib.util.module_from_spec(spec);spec.loader.exec_module(h)

def dump(path,value): path.write_text(json.dumps(value),encoding='utf-8')
def digest(path): return hashlib.sha256(path.read_bytes()).hexdigest()

def run_checks(directory):
    base=Path(directory)
    h.BASE=str(base);h.P=lambda name:str(base/name)
    h.IDENTITY_FILE=str(base/'network_identity.json')
    h.PORT_ALERTS_DB=str(base/'port_alerts.sqlite3')
    h.AUTH_FILE=str(base/'auth.json')
    home={'valid':True,'iface':'wlan0','kind':'wifi','ssid':'Casa','bssid':'00:11:22:33:44:01'}
    school={**home,'ssid':'DOCENTES_TESVG','bssid':'00:11:22:33:44:02'}
    config=network.empty_config()
    dump(base/'network_identity.json',config)
    config,_=network.enroll(h.IDENTITY_FILE,'ZTE',home)
    config,pid,_=network.register(h.IDENTITY_FILE,'Edificio H',school)
    h.NETWORK_DB={'ZTE':{},'DOCENTES':{},pid:{}}
    h.sync_profiles(config)
    a,b,c,d,e,f=['02:00:00:00:00:'+str(i).zfill(2) for i in range(1,7)]
    h.NETWORK_DB['ZTE'][a]={'ip':'192.0.2.11','name':'Equipo casa','first':100,'last':200,'trusted':True,'ports':[80],'ports_at':200}
    h.NETWORK_DB['DOCENTES'][a]={'ip':'198.51.100.11','name':'Equipo escuela','first':150,'last':250,'trusted':True,'ports':[]}
    h.NETWORK_DB[pid][b]={'ip':'198.51.100.22','name':'Laptop H','first':300,'last':400,'trusted':False,'ports':[443],'ports_at':400}
    h.ORPHAN_INVENTORIES={'profile:p_deleted':{f:{'ip':'192.0.2.15','name':'Origen anterior'}}}
    dump(base/'network_profiles.json',{'networks':{'ZTE':{c:{'ip':'192.0.2.12','last':100,'name':'Heredado casa'}}}})
    # Compartir IP no demuestra pertenencia a ZTE.
    dump(base/'devices.json',{d:{'ip':'192.0.2.11','last':900,'name':'Sin asignar'}})
    dump(base/'known_devices.json',{})
    dump(base/'devices_by_network.json',{'version':1,'profiles':{'profile:'+name:records for name,records in h.NETWORK_DB.items()}})
    h.FEATURE_STORE=h.FeatureStore(h.PORT_ALERTS_DB)
    with sqlite3.connect(h.PORT_ALERTS_DB) as connection:
        connection.execute('INSERT INTO feature_devices VALUES(?,?,?,?,?,?,?)',('profile:'+pid,b,'198.51.100.22','Laptop H',300,390,None))
        for i in range(205):
            connection.execute('INSERT INTO feature_history(scope,mac,ts,kind,summary,details) VALUES(?,?,?,?,?,?)',('profile:'+pid,b,300+i,'test','Evento H '+str(i),'{}'))
        connection.execute('INSERT INTO feature_history(scope,mac,ts,kind,summary,details) VALUES(?,?,?,?,?,?)',('profile:ZTE',a,200,'test','Solo casa','{}'))
        connection.execute('INSERT INTO feature_history(scope,mac,ts,kind,summary,details) VALUES(?,?,?,?,?,?)',('DOCENTES|wlan0|198.51.100.0/24',a,200,'test','Anterior escuela','{}'))
        connection.execute('INSERT INTO feature_history(scope,mac,ts,kind,summary,details) VALUES(?,?,?,?,?,?)',('wlan0|192.0.2.0/24|192.0.2.1',e,200,'test','Sin clasificar','{}'))
    connection.close()
    catalog=h.archived_records();groups={g['id']:g for g in catalog['profiles']}
    assert set(groups)=={'ZTE','DOCENTES',pid,'__unassigned__'}
    assert groups['ZTE']['label']=='ZTE (casa)' and groups[pid]['label']=='Edificio H'
    assert {x['mac'] for x in groups['ZTE']['devices']}=={a,c}
    assert {x['mac'] for x in groups['__unassigned__']['devices']}=={d,e,f}
    assert groups['ZTE']['needs_review'] and not groups[pid]['needs_review']
    assert groups[pid]['devices'][0]['ports']==[443]
    assert groups['DOCENTES']['devices'][0]['name']=='Equipo escuela'
    page=h.archive_device_record(pid,b);all_ids=[x['id'] for x in page['history']]
    assert len(all_ids)==100 and page['next_before'] is not None
    while page['next_before'] is not None:
        page=h.archive_device_record(pid,b,page['next_before']);all_ids += [x['id'] for x in page['history']]
    assert len(all_ids)==205 and len(set(all_ids))==205
    assert [x['summary'] for x in h.archive_device_record('ZTE',a)['history']]==['Solo casa']
    assert [x['summary'] for x in h.archive_device_record('DOCENTES',a)['history']]==['Anterior escuela']
    try:h.archive_device_record('ZTE',b)
    except ValueError:pass
    else:raise AssertionError('cross-profile device accepted')
    # Mapas historicos disponibles aunque no exista un enlace activo.
    h.LINK.update(ready=False)
    snap=h.snapshot('ZTE',force_history=True)
    assert snap['historical'] and snap['historical_review'] and {x['mac'] for x in snap['devices']}=={a,c}
    assert all(not x['online'] for x in snap['devices']) and snap['health'] is None
    original=copy.deepcopy(h.NETWORK_DB)
    protected={name:digest(base/name) for name in ('devices_by_network.json','devices.json','network_profiles.json','known_devices.json')}
    h.init_auth()
    server=h.ThreadingHTTPServer(('127.0.0.1',0),h.Handler)
    thread=threading.Thread(target=server.serve_forever,daemon=True);thread.start()
    port=server.server_address[1]
    def request(method,path,body=None,cookie=None,csrf=None):
        connection=http.client.HTTPConnection('127.0.0.1',port,timeout=10)
        headers={'Content-Type':'application/json','Origin':f'http://127.0.0.1:{port}'}
        if cookie:headers['Cookie']=cookie
        if csrf:headers['X-CSRF-Token']=csrf
        connection.request(method,path,json.dumps(body) if body is not None else None,headers)
        response=connection.getresponse();raw=response.read();status=response.status;response_headers=dict(response.getheaders());connection.close()
        return status,json.loads(raw),response_headers
    try:
        payload={'run_id':h.RUN_ID,'profile_id':pid,'previous_label':'Edificio H','confirmed':True}
        assert request('POST','/api/profiles/forget',payload)[0]==401
        status,result,headers=request('POST','/api/login',{'username':'admin','password':'1234'})
        assert status==200
        cookie=headers['Set-Cookie'].split(';',1)[0]
        status,snap,_=request('GET','/api/state?network=ZTE',cookie=cookie);assert status==200
        csrf=snap['csrf']
        assert request('POST','/api/profiles/forget',payload,cookie=cookie)[0]==403
        for wrong in ({**payload,'confirmed':False},{**payload,'run_id':'stale'},{**payload,'previous_label':'another'}):
            assert request('POST','/api/profiles/forget',wrong,cookie,csrf)[0]==400
        h.ACTIVE_NETWORK=pid;h.db=h.NETWORK_DB[pid];h.LINK.update(ready=True,candidate=pid)
        status,result,_=request('POST','/api/profiles/forget',payload,cookie,csrf)
        assert status==200 and result['ok'] and not h.LINK['ready'] and h.ACTIVE_NETWORK is None
        current=network.load_config(h.IDENTITY_FILE)
        assert current['profiles'][pid]['forgotten'] and current['profiles'][pid]['matches']==[]
        assert current['profiles']['ZTE']['matches']
        assert network.resolve_profile(school,current)[0] is None
        assert h.NETWORK_DB==original
        assert all(digest(base/name)==sha for name,sha in protected.items())
        status,catalog,_=request('GET','/api/archive',cookie=cookie)
        assert status==200 and next(g for g in catalog['profiles'] if g['id']==pid)['count']==1
        assert next(g for g in catalog['profiles'] if g['id']==pid)['forgotten']
        current,_=network.enroll(h.IDENTITY_FILE,pid,school);h.sync_profiles(current)
        assert not current['profiles'][pid]['forgotten'] and network.resolve_profile(school,current)[0]==pid
        assert any(base.glob('network_identity.json.backup-*'))
    finally:server.shutdown();server.server_close();thread.join(timeout=5)
    # El manifiesto del paquete corresponde a los cinco programas completos.
    manifest=json.loads((PACKAGE/'VERSION_NETWATCH.json').read_text(encoding='utf-8'))
    assert all(digest(PACKAGE/name)==sha for name,sha in manifest['files'].items())
    print('PASS: profile grouping, no IP-based reassignment, deduplication, historical map data without active link, isolated/paginated events, authenticated CSRF-protected forget, no inventory changes, backups, restore, manifest hashes.')

with tempfile.TemporaryDirectory() as directory:run_checks(directory)
