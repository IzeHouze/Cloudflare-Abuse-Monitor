import re, socketserver, socket, os, json, sqlite3, sys, subprocess, threading, uuid, ipaddress, contextlib, io, time
from collections import defaultdict
from datetime import timedelta
from pathlib import Path
sys.path.insert(0, '/opt/cloudflare-events')
import scores, evaluator, reporter
DB='/opt/cloudflare-events/events.db'
JOBS={}; LOCK=threading.Lock()
class Fault(Exception):
    def __init__(self, code, message): self.code=code; super().__init__(message)
def query(sql, args=()):
    with contextlib.closing(sqlite3.connect('file:'+DB+'?mode=ro',uri=True,timeout=10)) as c:
        c.row_factory=sqlite3.Row
        return [dict(r) for r in c.execute(sql,args)]
def integer(v, lo, hi):
    if type(v) is not int or not lo<=v<=hi: raise Fault(400,'Invalid integer parameter')
    return v
def ip(v):
    try: ipaddress.ip_address(v); return v
    except (ValueError,TypeError): raise Fault(400,'Invalid IP address')
def evaluation(address=None, explain=False, window=None):
    config = evaluator.load_config()
    with contextlib.closing(sqlite3.connect('file:'+DB+'?mode=ro', uri=True, timeout=10)) as conn:
        conn.row_factory = sqlite3.Row
        conn.execute('PRAGMA query_only=ON')
        return evaluator.run(config, conn, evaluator.utc_now(), ip=address, explain=explain, window=window)


WINDOW_HOURS = {'24h': 24, '7d': 168, '30d': 720, 'all': None}


def selected_window(args, allow_all=False):
    window = args.get('window')
    if window is not None and (not isinstance(window, str) or window not in WINDOW_HOURS or (window == 'all' and not allow_all)):
        raise Fault(400, 'Invalid observation window')
    return window


def score_hours(args, default=None):
    window = selected_window(args, allow_all=True)
    hours = args.get('hours')
    if window is not None:
        if hours is not None:
            raise Fault(400, 'Specify hours or window, not both')
        return WINDOW_HOURS[window]
    return integer(hours, 1, 8760) if hours is not None else default


def exclusions(action, args):
    # Broker serializes requests; atomic replacement prevents partial reads by core.
    config = evaluator.load_config()
    entries = config.setdefault('exclusions', [])
    if action == 'list':
        return {'exclusions': entries, 'excluded_ips': config['excluded_ips'],
                'excluded_asns': config['excluded_asns']}
    try:
        cidr = str(ipaddress.ip_network(args.get('cidr'), strict=True))
        if action == 'add':
            reason = args.get('reason')
            if not isinstance(reason, str) or not reason.strip() or len(reason) > 500:
                raise ValueError('Reason must contain 1–500 characters')
            if any(ipaddress.ip_network(e['cidr']) == ipaddress.ip_network(cidr) for e in entries):
                raise Fault(409, 'Exclusion already exists')
            entries.append({'cidr': cidr, 'reason': reason, 'expires_at': args.get('expires_at')})
        else:
            config['exclusions'] = [e for e in entries if ipaddress.ip_network(e['cidr']) != ipaddress.ip_network(cidr)]
            if len(config['exclusions']) == len(entries):
                raise Fault(404, 'Exclusion not found')
        evaluator.validate_config(config)
    except (ValueError, TypeError, KeyError) as exc:
        raise Fault(400, str(exc))
    path = Path(DB).parent / 'evaluation.json'
    import tempfile
    fd, name = tempfile.mkstemp(dir=path.parent, prefix='.evaluation-')
    try:
        with os.fdopen(fd, 'w') as f:
            json.dump(config, f, indent=4)
            f.write('\n')
            f.flush()
            os.fsync(f.fileno())
        os.replace(name, path)
        directory = os.open(path.parent, os.O_DIRECTORY)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)
    finally:
        if os.path.exists(name):
            os.unlink(name)
    return config['exclusions']

def generate(j):
    try:
        p=subprocess.run(['/usr/bin/python3','/opt/cloudflare-events/reporter.py','--generate'],capture_output=True,text=True,timeout=900)
        result={'status':'completed' if p.returncode==0 else 'failed','exit_code':p.returncode,'output':p.stdout[-32000:]}
    except Exception: result={'status':'failed','message':'Generation interrupted; inspect reports before retrying'}
    with LOCK: JOBS[j].update(result)
def dispatch(d):
    op=d.get('op'); a=d.get('args',{})
    if op=='health': query('SELECT 1'); return {'status':'ok'}
    if op=='scores':
        hours=score_hours(a)
        h,r=scores.get_scores(hours); return [dict(zip(h,x)) for x in r if x[4]>=integer(a.get('min_score',0),0,2147483647)]
    if op=='score':
        address = ip(a.get('ip'))
        hours = score_hours(a, 24)
        cutoff = " AND EventDateTime>=strftime('%Y-%m-%dT%H:%M:%SZ','now',?)" if hours is not None else ''
        params = (address, f'-{hours} hours', address) if hours is not None else (address, address)
        return query("WITH r AS (SELECT RayID,MAX(ThreatScore) Score FROM SecurityEvents WHERE ClientIP=? AND ClassifiedDateTime IS NOT NULL" + cutoff + " GROUP BY RayID) SELECT ? ClientIP,COUNT(*) Requests,SUM(CASE WHEN Score>0 THEN 1 ELSE 0 END) Suspicious,MAX(Score) MaxScore,SUM(Score) TotalScore FROM r", params)[0]
    if op=='candidates': return evaluation(window=selected_window(a))
    if op=='candidate':
        result = evaluation(ip(a.get('ip')), True, selected_window(a))
        eligible = [r for r in result['Results'] if not r['Exclusions']]
        if not eligible: raise Fault(404, 'No eligible suspicious requests')
        return eligible[0]
    if op=='evaluation_detail': return evaluation(ip(a['ip']) if a.get('ip') else None, True, selected_window(a, allow_all=True))
    if op=='health_detail':
        import health
        return health.inspect(Path(DB).parent)
    if op=='versions':
        versions = {}
        for package in ('cloudflare-abuse-monitor', 'cloudflare-abuse-monitor-api'):
            result = subprocess.run(['/usr/bin/dpkg-query', '-W', '-f=${Version}', package], capture_output=True, text=True, timeout=5)
            versions[package] = result.stdout if result.returncode == 0 else None
        return versions
    if op=='collections':
        return query('SELECT * FROM CollectionHistory ORDER BY CollectionID DESC LIMIT ? OFFSET ?', (integer(a.get('limit',50),1,200),integer(a.get('offset',0),0,1000000)))
    if op=='configuration': return evaluator.load_config()
    if op in ('exclusions_list','exclusions_add','exclusions_remove'):
        return exclusions(op.split('_')[1], a)
    if op=='reports': return query('SELECT ReportID,ClientIP,ProviderName,ThreatScore,EventCount,ReportStatus,ReportingMethod,CreatedDateTime FROM AbuseReports ORDER BY ReportID DESC LIMIT ? OFFSET ?', (integer(a.get('limit',50),1,200),integer(a.get('offset',0),0,1000000)))
    if op in ('report','content','status_update','refresh','email_attempt'):
        rid=integer(a.get('id'),1,9223372036854775807)
        rows=query('SELECT * FROM AbuseReports WHERE ReportID=?',(rid,))
        if not rows: raise Fault(404,'Report not found')
        if op=='report': return rows[0]
        if op=='content': return {'ReportID':rid,'ReportBody':rows[0]['ReportBody']}
        try:
            if op=='email_attempt':
                action, attempt, digest = a.get('action'), a.get('attempt'), a.get('body_sha256')
                if (action not in ('reserve', 'release', 'complete')
                    or not isinstance(attempt, str) or not re.fullmatch(r'[0-9a-f]{32}', attempt)
                    or (action == 'reserve' and
                        (not isinstance(digest, str) or not re.fullmatch(r'[0-9a-f]{64}', digest)))):
                    raise Fault(400, 'Invalid email attempt')
                reporter.record_email_attempt(rid, action, attempt, digest)
            elif op=='refresh': reporter.refresh_report(rid)
            else:
                target=a.get('status'); ref=a.get('reference')
                if target not in ('Approved','Deferred','Dismissed','Submitted') or (ref is not None and (target!='Submitted' or not isinstance(ref,str) or len(ref)>500)): raise Fault(400,'Invalid status or reference')
                reporter.update_status(rid,target,ref)
        except RuntimeError as e: raise Fault(409,str(e))
        return query('SELECT ReportID,ReportStatus,ApprovedDateTime,SubmittedDateTime,ExternalReference FROM AbuseReports WHERE ReportID=?',(rid,))[0]
    if op=='status': return {'latest_collection':query('SELECT CollectionID,StartDateTime,EndDateTime,EventsReceived,EventsInserted,Status FROM CollectionHistory ORDER BY CollectionID DESC LIMIT 1'),'report_counts':query('SELECT ReportStatus,COUNT(*) Count FROM AbuseReports GROUP BY ReportStatus')}
    if op=='statistics': return query('SELECT COUNT(*) Events,COUNT(DISTINCT RayID) Requests,COUNT(DISTINCT ClientIP) IPs FROM SecurityEvents')[0]
    if op=='classifications': return query('SELECT Classification,COUNT(*) Events FROM SecurityEvents GROUP BY Classification ORDER BY Events DESC')
    if op=='generate':
        with LOCK:
            if any(x['status']=='running' for x in JOBS.values()): raise Fault(409,'Generation already running')
            while len(JOBS)>=100: JOBS.pop(next(iter(JOBS)))
            j=uuid.uuid4().hex; JOBS[j]={'id':j,'status':'running'}
            threading.Thread(target=generate,args=(j,),daemon=True).start(); return dict(JOBS[j])
    if op=='job':
        with LOCK:
            if a.get('id') not in JOBS: raise Fault(404,'Job not found')
            return dict(JOBS[a['id']])
    raise Fault(404,'Unknown operation')
class Handler(socketserver.StreamRequestHandler):
    def handle(self):
        self.request.settimeout(15)
        try:
            raw=self.rfile.readline(16385)
            if len(raw)>16384: raise Fault(413,'Request too large')
            result={'code':200,'data':dispatch(json.loads(raw))}
        except Fault as e: result={'code':e.code,'data':str(e)}
        except Exception as e:
            print(type(e).__name__,file=sys.stderr); result={'code':500,'data':'Backend operation failed'}
        self.wfile.write(json.dumps(result).encode()+b'\n')
if __name__=='__main__':
    # systemd owns socket permissions and passes the listening descriptor.
    server=socketserver.UnixStreamServer('/run/cloudflare-events-api.sock',Handler,bind_and_activate=False)
    server.socket.close(); server.socket=socket.socket(fileno=3); server.serve_forever()
