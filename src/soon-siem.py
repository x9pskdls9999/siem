#!/usr/bin/env python3
"""Soon SIEM. Install with python3 soon-siem.py install. No pip dependencies."""
import datetime as dt, json, os, sqlite3, time, subprocess as sp, sys, threading, secrets, shutil, socket, tempfile, traceback, re
from pathlib import Path
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
os.umask(0o077)
HOME=Path.home()
ROOT=HOME/'.local/share/soon-siem-v3'
APP=ROOT/'soon-siem.py'
UNIT='soon-siem-v3.service'
EVE=Path('/var/log/suricata/eve.json')
PORT=18765
URL=f'http://127.0.0.1:{PORT}/'
TOKEN=''
snapshot=None
def run(*args):
    try:
        p=sp.run(args,capture_output=True,text=True,errors='replace',timeout=4,env=dict(os.environ,LC_ALL='C'))
        return p.stdout.strip() if not p.returncode or p.stdout.strip() else ''
    except (OSError,sp.TimeoutExpired):return ''
def connect():
    db=sqlite3.connect(ROOT/'data.sqlite3',timeout=8)
    db.executescript("""CREATE TABLE IF NOT EXISTS events(k TEXT PRIMARY KEY,t INTEGER,src TEXT,level TEXT,msg TEXT,peer TEXT);
    CREATE INDEX IF NOT EXISTS bytime ON events(t);
    CREATE TABLE IF NOT EXISTS state(k TEXT PRIMARY KEY,v TEXT);""")
    return db
def state(db,k):
    return (db.execute('SELECT v FROM state WHERE k=?',(k,)).fetchone() or [''])[0]
def save(db,k,v):
    db.execute('INSERT OR REPLACE INTO state VALUES(?,?)',(k,str(v)))
def put(db,k,t,src,level,msg,peer=''):
    db.execute('INSERT OR IGNORE INTO events VALUES(?,?,?,?,?,?)',(k,int(t),src,level,str(msg)[:350],str(peer)[:140]))
def stamp(s):
    return int(dt.datetime.fromisoformat(str(s)).timestamp())
def eve(db):
    with EVE.open('rb') as f:
        s=os.fstat(f.fileno())
        key=f'{s.st_dev}:{s.st_ino}'
        off=int(state(db,'pos') or 0)
        if key!=state(db,'file') or off>s.st_size:
            off=max(0,s.st_size-4194304)
            if off:
                f.seek(off-1)
                f.readline()
                off=f.tell()
        f.seek(off)
        bad=0
        while f.tell()-off<4194304:
            pos=f.tell()
            line=f.readline()
            if not line.endswith(b'\n'):
                f.seek(pos)
                break
            if b'alert' not in line:continue
            try:
                x=json.loads(line)
                if x.get('event_type')!='alert':continue
                a=x['alert']
                put(db,f"eve:{key}:{pos}:{x['timestamp']}",stamp(x['timestamp']),'Suricata',
                    {1:'HIGH',2:'MEDIUM',3:'LOW'}.get(a.get('severity'),'INFO'),
                    str(a.get('signature_id',''))+' · '+a['signature'],f"{x.get('src_ip','?')} → {x.get('dest_ip','?')}")
            except (ValueError,KeyError,TypeError,AttributeError,OverflowError):bad+=1
        save(db,'file',key)
        save(db,'pos',f.tell())
        return f'읽기 가능 · 대기 {max(0,s.st_size-f.tell())//1024} KiB · 오류 {bad}'
def journal(db):
    opts=['journalctl','-q','--no-pager','-o','json','-u','opensnitchd','-u','mullvad-daemon','-u','soon-suricata']
    cur=state(db,'cursor')
    lines=run(*opts,*(['--after-cursor='+cur] if cur else ['-n','150']))
    if not lines:return '신규 기록 없음 · 접근 미확인' if not cur else '신규 기록 없음 또는 접근 제한'
    n=0
    for line in lines.splitlines():
        try:
            x=json.loads(line)
            pr=int(x.get('PRIORITY',6))
            src=x.get('_SYSTEMD_UNIT','system').split('.')[0]
            msg=str(x['MESSAGE'])
            if pr<=4 or re.search('disconnect|connect(ed|ing)|fail|denied|error|started|stopped',msg,re.I):
                put(db,'j:'+x['__CURSOR'],int(x['__REALTIME_TIMESTAMP'])//1000000,src,'MEDIUM' if pr<=3 else 'LOW' if pr==4 else 'INFO',msg)
            save(db,'cursor',x['__CURSOR'])
            n+=1
        except (KeyError,ValueError,TypeError):continue
    return f'{n}줄 확인'
def snitch(db):
    path=HOME/'opensnitch.db'
    if not path.is_file():return '선택 사항 · ~/opensnitch.db 없음'
    con=sqlite3.connect(path.as_uri()+'?mode=ro',uri=True,timeout=1)
    try:
        con.execute('pragma trusted_schema=OFF')
        con.row_factory=sqlite3.Row
        rows=con.execute('SELECT * FROM connections ORDER BY rowid DESC LIMIT 500')
        cols=[d[0].lower() for d in rows.description]
        if 'action' not in cols or 'time' not in cols:return '미지원 DB 형식'
        n=0
        for row in rows:
            x=dict(zip(cols,row))
            try:t=stamp(x['time'])
            except (ValueError,OverflowError):continue
            a=str(x['action'])
            peer=x.get('dst_host') or x.get('dst_ip') or x.get('destination') or ''
            msg=a+' · '+str(x.get('process') or x.get('process_path') or x.get('rule') or 'app')
            put(db,f"os:{x['time']}:{msg}:{peer}",t,'OpenSnitch','LOW' if a.lower() in ('deny','reject','drop') else 'INFO',msg,peer)
            n+=1
        return f'최근 {n}행 해석'
    finally:con.close()
def change(db,name,val,ok):
    old=state(db,name)
    if old!=val:
        put(db,str(time.time_ns()),time.time(),'상태','INFO' if ok else 'MEDIUM',name+' · '+(old or '시작')+' → '+val)
        save(db,name,val)
def collect(db):
    services={}
    for unit in ['opensnitchd','soon-suricata','soon-suricata-alerts','soon-suricata-update.timer','mullvad-daemon']:
        val=run('systemctl','is-active',unit) or 'unknown'
        services[unit]=val
        change(db,unit,val,val=='active')
    vpn=(run('mullvad','status').splitlines() or ['unknown'])[0][:70]
    change(db,'Mullvad VPN',vpn,vpn.startswith('Connected'))
    checks={}
    for label,fn in [('Suricata EVE',eve),('서비스 로그',journal),('연결 DB',snitch)]:
        try:checks[label]=fn(db)
        except PermissionError:checks[label]='권한 부족'
        except FileNotFoundError:checks[label]='파일 없음'
        except (OSError,sqlite3.Error,ValueError) as err:checks[label]=str(err)[:100]
    p=ROOT/'nft.txt'
    checks['nftables 조회 시각']=time.strftime('%m/%d %H:%M',time.localtime(p.stat().st_mtime)) if p.exists() else '미조회'
    if p.exists():checks['테이블 목록']=p.read_text()[:400].replace('table ','').replace('\n',' · ')
    now=int(time.time())
    try:
        base=Path('/sys/class/net/wg0-mullvad/statistics')
        new=[now]+[int((base/(d+'_bytes')).read_text()) for d in ('rx','tx')]
        old=json.loads(state(db,'net') or '[]')
        save(db,'net',json.dumps(new))
        checks['wg0-mullvad']='측정 중'
        if old and now>old[0]:
            checks['wg0-mullvad']='  '.join(f'{a} {max(0,new[i]-old[i])/(now-old[0])/1024:.1f} KiB/s' for i,a in [(1,'↓'),(2,'↑')])
    except OSError:checks['wg0-mullvad']='인터페이스 없음'
    db.execute('DELETE FROM events WHERE t<?',(now-30*86400,))
    db.commit()
    since=now-86400
    counts=dict(db.execute('SELECT level,count(*) FROM events WHERE t>=? GROUP BY level',(since,)))
    series=[0]*24
    for i,n in db.execute("SELECT (? - t)/3600,count(*) FROM events WHERE t>? AND t<=? AND src='Suricata' GROUP BY 1",(now,since,now)):
        series[23-i]=n
    repeats=list(db.execute("SELECT peer,count(*) FROM events WHERE src='Suricata' AND t>=? AND peer!='' GROUP BY peer HAVING count(*)>=3 ORDER BY 2 DESC LIMIT 5",(now-600,)))
    events=list(db.execute('SELECT t,src,level,msg,peer FROM events ORDER BY t DESC,rowid DESC LIMIT 300'))
    return dict(time=now,vpn=vpn,services=services,checks=checks,counts=counts,series=series,repeats=repeats,events=events)
def loop():
    global snapshot
    db=connect()
    while True:
        try:snapshot=collect(db)
        except Exception:
            db.rollback()
            traceback.print_exc()
        time.sleep(5)
HTML="""<!doctype html><html lang=ko><meta charset=utf-8><meta name=viewport content="width=device-width,initial-scale=1"><title>SOON / SIEM</title>
<style>
*{box-sizing:border-box}body{margin:0 auto;padding:4vw;max-width:1320px;background:#0b1017;color:#e7eff9;font:15px/1.55 system-ui;overflow-wrap:anywhere}
header,.line{display:flex;justify-content:space-between;gap:12px;align-items:center;flex-wrap:wrap}
h1{font:700 23px monospace;letter-spacing:2px}small,span{color:#9aafc4}section,.card{background:#121c28;border:1px solid #263548;border-radius:15px;padding:20px}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(min(100%,300px),1fr));gap:14px;margin:16px 0}
#cards{grid-template-columns:repeat(4,1fr)}h2{font-size:16px;margin:0 0 14px}.card strong{display:block;font:600 32px monospace;margin-top:7px}
.HIGH,.bad{color:#ff838a}.MEDIUM{color:#ffbf69}.LOW{color:#83baff}.INFO,.ok{color:#65e1c0}
.line{padding:7px 0;border-bottom:1px solid #243143;font-size:13px}
#bars{display:flex;height:88px;align-items:end;gap:5px;margin:20px 0 4px}i{background:#62ddc1;flex:1;border-radius:3px}
input,select{background:#0b111b;border:1px solid #35465c;color:white;padding:9px;border-radius:7px;max-width:100%}
.row{display:grid;grid-template-columns:110px 148px 80px 1fr;gap:8px;border-top:1px solid #253448;padding:13px 0;font-size:14px}
#feed{margin-top:18px}#live{font:13px monospace}#vpn{font-size:24px;font-weight:bold}
@media(max-width:720px){#cards{grid-template-columns:1fr 1fr}.row{grid-template-columns:1fr 1fr 70px;font-size:12px}.row div{grid-column:1/-1}section,.card{padding:14px}}
</style>
<header><h1>SOON <span>/</span> SIEM</h1><b id=live>수집기 연결 중</b></header>
<small>최근 24시간 · 심각도별 이벤트</small><div class=grid id=cards></div>
<div class=grid><section><h2>Mullvad VPN</h2><div id=vpn></div><div id=units></div></section>
<section><h2>수집 경로</h2><div id=checks></div></section>
<section><h2>Suricata 경보 · 24시간</h2><div id=bars></div><header><small>24시간 전</small><small>현재</small></header><br><b>반복 경보 · 10분간 3회 이상</b><div id=repeat></div></section></div>
<section><header><b>최근 이벤트 · 최대 300건</b><div><input id=q placeholder="IP, 서비스, 내용 검색"> <select id=level><option value="">전체 등급</option><option>HIGH</option><option>MEDIUM</option><option>LOW</option><option>INFO</option></select></div></header><div id=feed></div></section>
<script>
const $=id=>document.getElementById(id), token=location.hash.slice(1)||sessionStorage.keySIEM;
if(token){sessionStorage.keySIEM=token;history.replaceState(null,'','/')}
function add(p,t,v='',c=''){let e=document.createElement(t);e.textContent=v;e.className=c;p.append(e);return e}
let data;
function feed(){
 if(!data)return;
 let f=$('feed');f.replaceChildren();
 for(let r of data.events){
 if(($('level').value&&$('level').value!==r[2])||!r.join(' ').toLowerCase().includes($('q').value.toLowerCase()))continue;
 let e=add(f,'article','','row');let d=new Date(r[0]*1000);add(e,'span',d.toLocaleDateString()+' '+d.toLocaleTimeString());add(e,'b',r[1]);add(e,'b',r[2],r[2]);let a=add(e,'div',r[3]);if(r[4]){add(a,'br');add(a,'small',r[4])}}
 if(!f.children.length)f.textContent='표시할 기록 없음';
}
$('q').oninput=feed;$('level').onchange=feed;
function lines(id,obj){let p=$(id);p.replaceChildren();for(let [k,v] of Object.entries(obj)){let e=add(p,'div','','line');add(e,'span',k);add(e,'b',v,v==='active'?'ok':/권한|파일 없음|failed|inactive|unknown|미확인|없음$|오류 [1-9]/.test(v)?'MEDIUM':'')}}
async function update(){
 try{
 let res=await fetch('/data',{headers:{Authorization:'Bearer '+token},signal:AbortSignal.timeout(4000)});
 if(res.status===403)throw Error('터미널에서 open 명령으로 다시 열어줘');
 if(!res.ok)throw Error('수집 대기 중');
 data=await res.json();let d=data;
 if(Date.now()/1000-d.time>40)throw Error('수집 지연 · 마지막 기록 표시 중');
 $('live').textContent='● LIVE  '+new Date(d.time*1000).toLocaleTimeString();$('live').className='ok';
 $('cards').replaceChildren();for(let l of ['HIGH','MEDIUM','LOW','INFO']){let e=add($('cards'),'div',l,'card');add(e,'strong',d.counts[l]||0,l)}
 $('vpn').textContent=d.vpn;$('vpn').className=d.vpn.startsWith('Connected')?'ok':'bad';
 lines('units',d.services);lines('checks',d.checks);$('bars').replaceChildren();
 d.series.forEach((v,i)=>{let b=add($('bars'),'i');b.style.height=(v?90*v/Math.max(...d.series):2)+'%';b.style.opacity=v?1:.2;b.title=(23-i)+'~'+(24-i)+'시간 전 · '+v+'건'});
 lines('repeat',Object.fromEntries(d.repeats));if(!d.repeats.length)add($('repeat'),'small','해당 기록 없음');feed();
 }catch(e){$('live').className='bad';$('live').textContent=e.message==='Failed to fetch'?'수집기 연결 끊김':e.message}
}
update();setInterval(update,5000)
</script></html>"""
class Handler(BaseHTTPRequestHandler):
    def log_message(self,*a):pass
    def do_GET(self):
        if self.headers.get('Host')!=f'127.0.0.1:{PORT}':return self.send_error(403)
        if self.path=='/':body,typ=HTML,'text/html'
        elif self.path=='/data':
            if not secrets.compare_digest(self.headers.get('Authorization','').encode(),('Bearer '+TOKEN).encode()):return self.send_error(403)
            if snapshot is None:return self.send_error(503)
            body,typ=json.dumps(snapshot),'application/json'
        else:return self.send_error(404)
        raw=body.encode()
        self.send_response(200)
        self.send_header('Content-Type',typ+'; charset=utf-8')
        self.send_header('Content-Length',str(len(raw)))
        self.send_header('Cache-Control','no-store')
        self.send_header('Referrer-Policy','no-referrer')
        self.send_header('Content-Security-Policy',"default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'")
        self.end_headers()
        self.wfile.write(raw)
def show():
    link=URL+'#'+(ROOT/'token').read_text().strip()
    if not shutil.which('xdg-open') or sp.call(['xdg-open',link]):print('개인용 주소 · 공유 금지',link)
def refresh():
    result=sp.run(['/usr/bin/sudo','/usr/bin/nft','list','tables'],capture_output=False,stdout=sp.PIPE,text=True)
    if not result.returncode:(ROOT/'nft.txt').write_text(result.stdout)
def install():
    path=HOME/'.config/systemd/user'/UNIT
    if run('systemctl','--user','is-active',UNIT)!='active':
        with socket.socket() as s:
            s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1)
            try:s.bind(('127.0.0.1',PORT))
            except OSError:sys.exit('18765 포트가 이미 사용 중이야.')
    path.parent.mkdir(parents=True,exist_ok=True)
    if APP.resolve()!=Path(__file__).resolve():
        tmp=ROOT/'new.py'
        shutil.copyfile(__file__,tmp)
        tmp.replace(APP)
    if not (ROOT/'token').exists():(ROOT/'token').write_text(secrets.token_urlsafe(32))
    path.write_text("""[Unit]
Description=Soon SIEM local dashboard
[Service]
ExecStart=/usr/bin/python3 -I -u %h/.local/share/soon-siem-v3/soon-siem.py serve
Restart=on-failure
RestartSec=5
UMask=0077
NoNewPrivileges=yes
[Install]
WantedBy=default.target
""")
    for args in [['daemon-reload'],['enable',UNIT],['restart',UNIT]]:
        sp.run(['systemctl','--user',*args],check=True)
    for i in range(40):
        try:
            with socket.create_connection(('127.0.0.1',PORT),timeout=.3):break
        except OSError:time.sleep(.25)
    else:sys.exit('journalctl --user -u soon-siem-v3 -n 30 --no-pager')
    print('설치 완료 · 로그인 시 자동 시작')
    show()
def test():
    global ROOT,EVE
    with tempfile.TemporaryDirectory() as tmp:
        ROOT=Path(tmp)
        EVE=ROOT/'eve.json'
        db=connect()
        row=json.dumps(dict(event_type='alert',timestamp=dt.datetime.now(dt.timezone.utc).isoformat(),alert=dict(signature='test',severity=1)))
        EVE.write_text(row+'\n'+row[:10])
        eve(db);eve(db)
        assert db.execute('select level from events').fetchall()==[('HIGH',)]
        with EVE.open('a') as f:f.write(row[10:]+'\n')
        eve(db)
        EVE.rename(ROOT/'old')
        EVE.write_text(row+'\n')
        eve(db)
        assert db.execute('select count(*) from events').fetchone()[0]==3
        db.close()
        print('PASS · EVE / SQLite / 중복 방지 / 부분 기록 / 로그 회전')
if __name__=='__main__':
    cmd=sys.argv[1] if len(sys.argv)>1 else 'help'
    if cmd=='test':test();sys.exit()
    if os.geteuid()==0:sys.exit('sudo 없이 실행해줘.')
    ROOT.mkdir(parents=True,exist_ok=True,mode=0o700)
    if cmd=='install':install()
    elif cmd=='open':show()
    elif cmd=='nft':refresh()
    elif cmd=='serve':
        TOKEN=(ROOT/'token').read_text().strip()
        server=ThreadingHTTPServer(('127.0.0.1',PORT),Handler)
        threading.Thread(target=loop,daemon=True).start()
        server.serve_forever()
    else:print('python3 soon-siem.py install | open | nft | test')
