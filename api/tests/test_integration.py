"""Real HTTP/ASGI authentication and Unix RPC against disposable core data."""
import contextlib
import hashlib
import json
import pathlib
import shutil
import socketserver
import sqlite3
import sys
import tempfile
import threading
import unittest
from datetime import timedelta
from unittest.mock import patch
import asyncio

core = pathlib.Path(sys.argv.pop(1)).resolve()
sys.path[:0] = [str(core), str(pathlib.Path(__file__).resolve().parents[1] / 'package/opt/cloudflare-events-api')]
import broker, main, evaluator, scores, reporter

# Avoid adding httpx as a production dependency: invoke the ASGI contract directly.
def request(method, path, key=None, body=None):
    async def run():
        route, _, query = path.partition('?')
        headers = [(b'content-type', b'application/json')]
        if key: headers.append((b'x-api-key', key.encode()))
        messages = []
        async def receive(): return {'type':'http.request','body':json.dumps(body).encode() if body is not None else b'', 'more_body':False}
        async def send(message): messages.append(message)
        await main.app({'type':'http','asgi':{'version':'3.0'},'http_version':'1.1','method':method,'scheme':'http','path':route,'raw_path':route.encode(),'query_string':query.encode(),'headers':headers,'root_path':'','server':('localhost',80),'client':('localhost',1)},receive,send)
        return messages[0]['status'], json.loads(b''.join(m.get('body',b'') for m in messages[1:]))
    return asyncio.run(run())

class Integration(unittest.TestCase):
    def setUp(self):
        stack = contextlib.ExitStack(); self.addCleanup(stack.close)
        p = pathlib.Path(stack.enter_context(tempfile.TemporaryDirectory()))
        for f in ('evaluation.json','classification.json','providers.json','schema.sql'): shutil.copy(pathlib.Path(__file__).parent/'fixtures'/f,p/f)
        db = p/'events.db'; self.db=db; self.config=p/'evaluation.json'; self.keys=p/'keys.json'
        self.keys.write_text(json.dumps({k:{'hash':hashlib.sha256(k.encode()).hexdigest(),'scope':k} for k in ('read','write')}))
        now=evaluator.utc_now(); self.now=now
        with contextlib.closing(sqlite3.connect(db)) as c:
            c.executescript((p/'schema.sql').read_text()); c.execute('PRAGMA user_version=1')
            for i, days in enumerate((0,2,4,10,40)):
                stamp=(now-timedelta(days=days,minutes=2)).strftime('%Y-%m-%dT%H:%M:%SZ')
                c.execute('INSERT INTO SecurityEvents (RayID,EventDateTime,ClientIP,ClientASN,RequestPath,Action,Source,RuleID,CollectedDateTime,RawJSON,Classification,ThreatScore,ClassifiedDateTime) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)',(str(i),stamp,'192.0.2.1',64500,'/.env','block','custom','1',stamp,'{}','ConfigurationDiscovery',600,stamp))
            c.commit()
        for module, name, value in [(broker,'DB',str(db)),(evaluator,'CONFIG_PATH',str(self.config)),(scores,'DB_PATH',db),(reporter,'DB_PATH',str(db)),(main,'KEY_PATH',str(self.keys)),(main,'SOCKET_PATH',str(p/'rpc.sock'))]: stack.enter_context(patch.object(module,name,value))
        server=socketserver.UnixStreamServer(main.SOCKET_PATH,broker.Handler); stack.callback(server.server_close)
        t=threading.Thread(target=server.serve_forever,daemon=True); t.start(); stack.callback(t.join); stack.callback(server.shutdown)
    def get(self,path,key='read',code=200):
        status,data=request('GET','/api/v1/'+path,key); self.assertEqual(status,code,data); return data
    def test_windows(self):
        for window,count in [('24h',1),('7d',3),('30d',4),('all',5)]:
            self.assertEqual(self.get('scores?window='+window)[0]['Requests'],count)
            self.assertEqual(self.get('scores/192.0.2.1?window='+window)['Requests'],count)
        self.assertEqual(self.get('scores')[0]['Requests'],5)
        self.assertEqual(self.get('scores/192.0.2.1')['Requests'],1)
        self.assertEqual(self.get('scores?hours=168')[0]['Requests'],3)
        self.get('scores?hours=24&window=7d',code=400)
        self.get('scores?window=bad',code=422)
        self.get('candidates?window=all',code=422)
        data=self.get('evaluation/detail?ip=192.0.2.1&window=all')
        self.assertEqual(set(data['Windows']),{'24h','7d','30d'})
        self.assertEqual(data['Windows']['7d']['Results'][0]['Behavior']['ActiveDays'],3)
        self.assertEqual(data['Windows']['7d']['CandidatesIdentified'],1)
        self.assertEqual(self.get('candidates?window=7d')['CandidatesIdentified'],1)
        self.assertEqual(self.get('candidate'+'s/192.0.2.1?window=7d')['ClientIP'],'192.0.2.1')
        with contextlib.closing(sqlite3.connect(self.db)) as c:
            c.row_factory=sqlite3.Row
            expected=evaluator.run(evaluator.load_config(),c,self.now,ip='192.0.2.1',explain=True,window='7d')
        self.assertEqual(data['Windows']['7d']['Results'][0]['TotalScore'],expected['Results'][0]['TotalScore'])
    def test_auth_and_exclusions(self):
        self.get('health',None,401); self.get('health','bad',401)
        body={'cidr':'192.0.2.0/24','reason':'isolated test'}
        self.assertEqual(request('POST','/api/v1/exclusions','read',body)[0],403)
        self.assertEqual(request('POST','/api/v1/reports/generate','read')[0],403)
        self.assertEqual(request('POST','/api/v1/exclusions','write',body)[0],200)
        self.assertEqual(request('POST','/api/v1/exclusions','write',body)[0],409)
        self.assertEqual(self.get('candidates?window=7d')['CandidatesIdentified'],0)
        self.assertEqual(request('DELETE','/api/v1/exclusions?cidr=192.0.2.0%2F24','write')[0],200)
        self.assertEqual(self.get('candidates?window=7d')['CandidatesIdentified'],1)
        self.keys.write_text('{}'); self.get('health','read',401)
    def test_report_lifecycle(self):
        stamp=self.now.strftime('%Y-%m-%dT%H:%M:%SZ')
        with contextlib.closing(sqlite3.connect(self.db)) as c:
            c.execute("INSERT INTO AbuseReports (ClientIP,FirstObserved,LastObserved,EventCount,CreatedDateTime) VALUES (?,?,?,?,?)",('192.0.2.1',stamp,stamp,1,stamp)); c.commit()
        self.assertEqual(self.get('reports/1')['ClientIP'],'192.0.2.1')
        self.assertEqual(request('PATCH','/api/v1/reports/1/status','read',{'status':'Approved'})[0],403)
        self.assertEqual(request('PATCH','/api/v1/reports/1/status','write',{'status':'Approved'})[0],200)
        self.assertEqual(request('PATCH','/api/v1/reports/1/status','write',{'status':'Submitted'})[0],200)
        self.assertEqual(request('PATCH','/api/v1/reports/1/status','write',{'status':'Approved'})[0],409)

    def test_email_submission_lifecycle(self):
        stamp = self.now.strftime('%Y-%m-%dT%H:%M:%SZ')
        report_body = 'Review this report.\nEvidence in UTC.'
        with contextlib.closing(sqlite3.connect(self.db)) as c:
            c.execute(
                """INSERT INTO AbuseReports
                   (ClientIP, FirstObserved, LastObserved, EventCount, CreatedDateTime, ReportBody)
                   VALUES (?, ?, ?, ?, ?, ?)""",
                ('192.0.2.1', stamp, stamp, 1, stamp, report_body),
            )
            c.commit()
        route = '/api/v1/reports/1'
        attempt = 'a' * 32
        digest = hashlib.sha256(report_body.encode()).hexdigest()

        def email(action, code, token=attempt, body_sha256=None, key='write'):
            status, data = request('POST', route + '/email-attempt', key, {
                'action': action, 'attempt': token, 'body_sha256': body_sha256,
            })
            self.assertEqual(status, code, data)
            return data

        email('reserve', 403, body_sha256=digest, key='read')
        email('reserve', 409, body_sha256=digest)
        self.assertEqual(request('PATCH', route + '/status', 'write', {'status': 'Approved'})[0], 200)
        email('reserve', 400, token='bad', body_sha256=digest)
        email('reserve', 409, body_sha256='0' * 64)
        self.assertEqual(email('reserve', 200, body_sha256=digest)['ExternalReference'], 'smtp-pending:' + attempt)
        email('reserve', 200, body_sha256=digest)
        email('reserve', 409, token='b' * 32, body_sha256=digest)
        email('complete', 409, token='b' * 32)
        email('release', 409, token='b' * 32)
        self.assertEqual(request('PATCH', route + '/status', 'write', {'status': 'Submitted'})[0], 409)
        self.assertEqual(request('PATCH', route + '/status', 'write', {'status': 'Deferred'})[0], 409)

        self.assertIsNone(email('release', 200)['ExternalReference'])
        self.assertEqual(self.get('reports/1')['ReportStatus'], 'Approved')
        email('reserve', 200, token='b' * 32, body_sha256=digest)
        email('release', 409)
        completed = email('complete', 200, token='b' * 32)
        self.assertEqual(completed['ReportStatus'], 'Submitted')
        self.assertEqual(completed['ExternalReference'], 'smtp:' + 'b' * 32)
        self.assertEqual(email('complete', 200, token='b' * 32), completed)
        self.assertEqual(self.get('reports/1')['SentDateTime'], completed['SubmittedDateTime'])
        email('reserve', 409, body_sha256=digest)

    def test_legacy_reads(self):
        for route in ('health','versions','health/detail','status','statistics','statistics/classifications','scores','candidates','reports','evaluation/detail','collections','configuration','exclusions','openapi.json'): self.get(route)
        self.assertEqual(self.get('openapi.json')['info']['version'],'0.3.0')
        self.assertEqual(request('POST','/api/v1/evaluation/run?window=7d','write')[0],200)
        self.assertEqual(request('POST','/api/v1/evaluation/run','read')[0],403)

unittest.main()
