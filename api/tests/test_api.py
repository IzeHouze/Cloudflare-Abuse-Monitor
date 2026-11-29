import sys, tempfile, shutil, sqlite3, pathlib, unittest
from unittest.mock import patch
from fastapi.testclient import TestClient
from contextlib import closing
core=pathlib.Path(sys.argv.pop(1)).resolve()
sys.path[:0]=[str(core),str(pathlib.Path(__file__).resolve().parents[1]/'package/opt/cloudflare-events-api')]
import broker, main, evaluator
class Tests(unittest.TestCase):
 def test_backend(self):
  with tempfile.TemporaryDirectory() as d:
   p=pathlib.Path(d)
   for f in ('evaluation.json','classification.json','providers.json','schema.sql'): shutil.copy(core/f,p/f)
   with closing(sqlite3.connect(p/'events.db')) as c, c:
    c.executescript((p/'schema.sql').read_text()); c.execute('PRAGMA user_version=1')
   with patch.object(broker,'DB',str(p/'events.db')),patch.object(evaluator,'CONFIG_PATH',str(p/'evaluation.json')):
    call=lambda op,**args:broker.dispatch({'op':op,'args':args})
    self.assertEqual(call('health'),{'status':'ok'})
    self.assertEqual(call('candidates')['Candidates'],[])
    self.assertEqual(call('evaluation_detail',ip='192.0.2.1')['Results'],[])
    self.assertEqual(call('collections'),[])
    self.assertNotEqual(call('health_detail')['Status'],'Error')
    self.assertEqual(len(call('exclusions_add',cidr='192.0.2.0/24',reason='test')),1)
    with self.assertRaises(broker.Fault): call('exclusions_add',cidr='192.0.2.0/24',reason='test')
    with self.assertRaises(broker.Fault): call('exclusions_add',cidr='192.0.2.1/24',reason='test')
    self.assertEqual(call('exclusions_remove',cidr='192.0.2.0/24'),[])
 def test_http(self):
  client=TestClient(main.app)
  self.assertEqual(client.get('/api/v1/health').status_code,401)
  main.app.dependency_overrides[main.auth]=lambda:'read'
  try:
   with patch.object(main,'rpc',return_value={'ok':True}):
    self.assertEqual(client.get('/api/v1/health/detail').status_code,200)
    self.assertEqual(client.post('/api/v1/exclusions',json={'cidr':'192.0.2.0/24','reason':'test'}).status_code,403)
    self.assertEqual(client.delete('/api/v1/exclusions?cidr=192.0.2.0/24').status_code,403)
    main.app.dependency_overrides[main.auth]=lambda:'write'
    self.assertEqual(client.post('/api/v1/exclusions',json={'cidr':'192.0.2.0/24','reason':'test'}).status_code,200)
  finally: main.app.dependency_overrides.clear()
unittest.main()
