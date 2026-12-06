from typing import Literal
Window = Literal["24h", "7d", "30d", "all"]
SingleWindow = Literal["24h", "7d", "30d"]
import hashlib,hmac,json,socket
from fastapi import FastAPI,Depends,HTTPException,Query
from fastapi.security import APIKeyHeader
from pydantic import BaseModel
app=FastAPI(title='Cloudflare Abuse Monitor API',version='0.3.0',docs_url=None,redoc_url=None,openapi_url=None)
KEY_PATH = '/etc/cloudflare-events-api/keys.json'
SOCKET_PATH = '/run/cloudflare-events-api.sock'
header=APIKeyHeader(name='X-API-KEY',auto_error=False)
def auth(key=Depends(header)):
    if not key or len(key)>256: raise HTTPException(401,'Invalid API key')
    digest=hashlib.sha256(key.encode()).hexdigest()
    try:
        with open(KEY_PATH) as f: keys=json.load(f)
    except (OSError,ValueError): raise HTTPException(503,'Key store unavailable')
    scope=None
    for item in keys.values():
        if hmac.compare_digest(digest,item['hash']): scope=item['scope']
    if scope is None: raise HTTPException(401,'Invalid API key')
    return scope
def write(scope=Depends(auth)):
    if scope!='write': raise HTTPException(403,'Write permission required')
def rpc(op,**args):
    try:
        with socket.socket(socket.AF_UNIX,socket.SOCK_STREAM) as s:
            s.settimeout(60); s.connect(SOCKET_PATH); s.sendall(json.dumps({'op':op,'args':args}).encode()+b'\n')
            with s.makefile('rb') as f: result=json.loads(f.readline(32*1024*1024))
    except (OSError,ValueError): raise HTTPException(503,'Backend unavailable')
    if result['code']!=200: raise HTTPException(result['code'],result['data'])
    return result['data']
r='/api/v1'
@app.get(r+'/health',dependencies=[Depends(auth)])
def health(): return rpc('health')
@app.get(r+'/scores',dependencies=[Depends(auth)])
def scores(hours:int|None=Query(None,ge=1,le=8760),min_score:int=Query(0,ge=0,le=2147483647),window:Window|None=None): return rpc('scores',hours=hours,min_score=min_score,window=window)
@app.get(r+'/scores/{ip}',dependencies=[Depends(auth)])
def score(ip:str,hours:int|None=Query(None,ge=1,le=8760),window:Window|None=None): return rpc('score',ip=ip,hours=hours,window=window)
@app.get(r+'/candidates',dependencies=[Depends(auth)])
def candidates(window:SingleWindow|None=None): return rpc('candidates',window=window)
@app.get(r+'/candidates/{ip}',dependencies=[Depends(auth)])
def candidate(ip:str,window:SingleWindow|None=None): return rpc('candidate',ip=ip,window=window)
@app.post(r+'/evaluation/run',dependencies=[Depends(write)])
def evaluate(window:SingleWindow|None=None): return rpc('candidates',window=window)
@app.get(r+'/reports',dependencies=[Depends(auth)])
def reports(limit:int=Query(50,ge=1,le=200),offset:int=Query(0,ge=0,le=1000000)): return rpc('reports',limit=limit,offset=offset)
@app.post(r+'/reports/generate',status_code=202,dependencies=[Depends(write)])
def generate(): return rpc('generate')
@app.get(r+'/reports/{id}',dependencies=[Depends(auth)])
def report(id:int): return rpc('report',id=id)
@app.get(r+'/reports/{id}/content',dependencies=[Depends(auth)])
def content(id:int): return rpc('content',id=id)
class Status(BaseModel):
    status:str
    reference:str|None=None
@app.patch(r+'/reports/{id}/status',dependencies=[Depends(write)])
def update(id:int,body:Status): return rpc('status_update',id=id,status=body.status,reference=body.reference)
class EmailAttempt(BaseModel):
    action: Literal['reserve', 'release', 'complete']
    attempt: str
    body_sha256: str | None = None

@app.post(r + '/reports/{id}/email-attempt', dependencies=[Depends(write)])
def email_attempt(id: int, body: EmailAttempt):
    return rpc('email_attempt', id=id, **body.model_dump())

@app.post(r+'/reports/{id}/refresh',dependencies=[Depends(write)])
def refresh(id:int): return rpc('refresh',id=id)
@app.get(r+'/status',dependencies=[Depends(auth)])
def status(): return rpc('status')
@app.get(r+'/statistics',dependencies=[Depends(auth)])
def statistics(): return rpc('statistics')
@app.get(r+'/statistics/classifications',dependencies=[Depends(auth)])
def classifications(): return rpc('classifications')
@app.get(r+'/jobs/{id}',dependencies=[Depends(auth)])
def job(id:str): return rpc('job',id=id)
@app.get(r+'/openapi.json',dependencies=[Depends(auth)])
def schema(): return app.openapi()


@app.get(r + '/health/detail', dependencies=[Depends(auth)])
def health_detail():
    return rpc('health_detail')

@app.get(r + '/versions', dependencies=[Depends(auth)])
def versions():
    return rpc('versions')

@app.get(r + '/evaluation/detail', dependencies=[Depends(auth)])
def evaluation_detail(ip: str | None = None, window: Window | None = None):
    return rpc('evaluation_detail', ip=ip, window=window)

@app.get(r + '/collections', dependencies=[Depends(auth)])
def collections(limit: int = Query(50, ge=1, le=200), offset: int = Query(0, ge=0, le=1000000)):
    return rpc('collections', limit=limit, offset=offset)

@app.get(r + '/configuration', dependencies=[Depends(auth)])
def configuration():
    return rpc('configuration')

class Exclusion(BaseModel):
    cidr: str
    reason: str
    expires_at: str | None = None

@app.get(r + '/exclusions', dependencies=[Depends(auth)])
def list_exclusions():
    return rpc('exclusions_list')

@app.post(r + '/exclusions', dependencies=[Depends(write)])
def add_exclusion(body: Exclusion):
    return rpc('exclusions_add', **body.model_dump())

@app.delete(r + '/exclusions', dependencies=[Depends(write)])
def remove_exclusion(cidr: str):
    return rpc('exclusions_remove', cidr=cidr)
