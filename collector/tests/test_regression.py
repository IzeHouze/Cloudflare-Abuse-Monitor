import unittest
import tempfile
import sqlite3
import shutil
import sys
import json
import hashlib
from contextlib import closing
from pathlib import Path
from datetime import datetime, timezone
from unittest.mock import patch
import subprocess

APP = Path(__file__).resolve().parents[1] / 'application'
sys.path.insert(0, str(APP))
import evaluator, collector, health, classifier, reporter, scores, initdb

class Regression(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.base = Path(self.temp.name)
        for name in ('schema.sql', 'evaluation.json', 'classification.json', 'providers.json'):
            shutil.copy(APP / name, self.base)
        self.db = self.base / 'events.db'
        self.conn = sqlite3.connect(self.db)
        self.addCleanup(self.conn.close)
        self.conn.row_factory = sqlite3.Row
        self.conn.executescript((APP/'schema.sql').read_text())
        self.conn.execute('PRAGMA user_version=1')
        self.config = json.loads((APP/'evaluation.json').read_text())
        self.now = datetime(2026,11,29,12,tzinfo=timezone.utc)
        self.stamp = '2026-11-29T11:59:00Z'
    def event(self, ip='192.0.2.1', ray='a', score=600, action='block'):
        self.conn.execute('INSERT INTO SecurityEvents (RayID,EventDateTime,ClientIP,ClientASN,RequestPath,Action,Source,RuleID,CollectedDateTime,RawJSON,Classification,ThreatScore,ClassifiedDateTime) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)', (ray,self.stamp,ip,64500,'/.env',action,'custom','1',self.stamp,'{}','ConfigurationDiscovery',score,self.stamp))
        self.conn.commit()
    def evaluate(self):
        return evaluator.run(self.config,self.conn,self.now,explain=True)
    def test_dedup_and_threshold(self):
        self.event(); self.event(action='log',score=8)
        r=self.evaluate()['Results'][0]
        self.assertEqual(r['TotalScore'],600)
        self.assertEqual(r['SuspiciousRequests'],1)
        self.assertTrue(r['ReportingEligible'])
    def test_cidr_and_expiry(self):
        self.event(); self.event(ip='2001:db8::1',ray='b')
        self.config['exclusions']=[{'cidr':'192.0.2.0/24','reason':'test'}, {'cidr':'2001:db8::/32','reason':'expired','expires_at':'2026-11-29T12:00:00Z'}]
        r=self.evaluate(); self.assertEqual(r['CandidatesIdentified'],1)
        self.assertEqual(r['Candidates'][0]['ClientIP'],'2001:db8::1')
        self.config['exclusions'][1]['expires_at']='2026-11-30T00:00:00Z'
        self.assertEqual(self.evaluate()['CandidatesIdentified'],0)
    def test_invalid_config(self):
        self.config['exclusions']=[{'cidr':'bad','reason':'test'}]
        with self.assertRaises(ValueError): self.evaluate()
    def test_legacy_asn(self):
        self.event(); self.config['excluded_asns']=[64500]
        self.assertEqual(self.evaluate()['CandidatesIdentified'],0)
    def test_classification(self):
        with patch.object(classifier,'CONFIG_PATH',str(APP/'classification.json')):
            self.assertEqual(classifier.classify('/.env',classifier.load_rules())[0],'ConfigurationDiscovery')
    def test_health_read_only(self):
        before=hashlib.sha256(self.db.read_bytes()).digest()
        result=health.inspect(self.base)
        self.assertEqual(result['Status'],'Warning',result)
        self.assertEqual(before,hashlib.sha256(self.db.read_bytes()).digest())
    def test_scores(self):
        self.event(); self.event(action='log',score=8)
        with patch.object(scores,'DB_PATH',self.db):
            self.assertEqual(scores.get_scores()[1][0][1:],(1,1,600,600))
    def test_schema(self):
        self.conn.row_factory = None
        initdb.check_structure(self.conn,(APP/'schema.sql').read_text())
        self.conn.execute('DROP INDEX IX_Events_ClientIP')
        with self.assertRaises(RuntimeError): initdb.check_structure(self.conn,(APP/'schema.sql').read_text())
    def test_report_lifecycle(self):
        self.event()
        self.conn.execute("INSERT INTO AbuseReports (ClientIP,FirstObserved,LastObserved,EventCount,CreatedDateTime) VALUES (?,?,?,?,?)",('192.0.2.1',self.stamp,self.stamp,1,self.stamp)); self.conn.commit()
        self.assertFalse(self.evaluate()['Results'][0]['ReportingEligible'])
        with patch.object(reporter,'DB_PATH',str(self.db)):
            reporter.update_status(1,'Approved'); reporter.update_status(1,'Submitted')
            with self.assertRaises(RuntimeError): reporter.update_status(1,'Approved')
    def test_collection_recovery(self):
        self.conn.execute("INSERT INTO CollectionHistory (StartDateTime,Status) VALUES (?, 'Running')",(self.stamp,)); self.conn.commit()
        bounds=subprocess.CompletedProcess([],0,self.stamp+'\n2026-11-29T12:00:00Z\n','')
        payload=subprocess.CompletedProcess([],0,json.dumps({'data':{'viewer':{'zones':[{'firewallEventsAdaptive':[]}]}}}),'')
        with patch.object(collector,'DB_PATH',str(self.db)), patch.object(collector.subprocess,'run',side_effect=[bounds,payload]):
            self.assertEqual(collector.collect(),0)
        rows=self.conn.execute('SELECT Status,QueryWindowStart FROM CollectionHistory ORDER BY CollectionID').fetchall()
        self.assertEqual([tuple(r) for r in rows],[('Failed',None),('Success',self.stamp)])
    def test_collection_failure(self):
        with patch.object(collector,'DB_PATH',str(self.db)), patch.object(collector.subprocess,'run',side_effect=subprocess.TimeoutExpired('helper',10)):
            self.assertEqual(collector.collect(),1)
        self.assertEqual(self.conn.execute('SELECT Status FROM CollectionHistory').fetchone()[0],'Failed')

    def test_legacy_schema(self):
        with closing(sqlite3.connect(":memory:")) as old:
            old.executescript((Path(__file__).parent/"schema-0.1.3.sql").read_text())
            initdb.check_structure(old, (APP/"schema.sql").read_text())
            old.execute("DROP INDEX UX_Reports_ActiveIP")
            old.execute("CREATE UNIQUE INDEX UX_Reports_ActiveIP ON AbuseReports(ClientIP) WHERE ReportStatus IN ('Pending','Approved','Other')")
            with self.assertRaises(RuntimeError):
                initdb.check_structure(old, (APP/"schema.sql").read_text())
    def test_long_term(self):
        for day in (24,25,26):
            self.stamp=f"2026-11-{day}T12:00:00Z"
            self.event(ray=str(day),score=600)
        result=evaluator.run(self.config,self.conn,self.now,explain=True,window="all")
        self.assertEqual(result["Windows"]["24h"]["CandidatesIdentified"],0)
        self.assertEqual(result["Windows"]["7d"]["CandidatesIdentified"],1)
        self.assertEqual(result["Windows"]["30d"]["CandidatesIdentified"],0)
        self.assertEqual(result["Windows"]["7d"]["Results"][0]["Behavior"]["ActiveDays"],3)
        self.assertEqual(self.evaluate()["CandidatesIdentified"],0)
        self.config["enable_long_term_candidates"]=True
        self.assertEqual(self.evaluate()["CandidatesIdentified"],1)
        self.config["excluded_ips"]=["192.0.2.1"]
        self.assertEqual(self.evaluate()["CandidatesIdentified"],0)

if __name__=='__main__': unittest.main(verbosity=2)
