#!/usr/bin/env python3
"""Soon SIEM 4.1 • local companion for v3. Python 3.11+, no pip required."""
import os, sys, time, subprocess as sp, sqlite3, json, hashlib, http.client, shutil, tempfile, traceback, ipaddress, datetime, re, statistics, fcntl, tomllib, html
from pathlib import Path
os.umask(0o077)
H=Path.home()
V=H/'.local/share/soon-siem-v3'
R=H/'.local/share/soon-siem-v4'
P=V/'noctalia-source/siem'
UNIT='soon-siem-v4.service'
U=H/'.config/systemd/user'/UNIT
DEFAULT=dict(repeat=3,denies=10,login=5,upload_mib_s=5,upload_seconds=30,retention=30,notify=True,
 files=['/etc/passwd','/etc/group','/etc/sudoers','/etc/nftables.conf','/etc/ssh/sshd_config','/etc/hosts','/etc/suricata/suricata.yaml','~/.ssh/authorized_keys','~/.config/opensnitch/settings.conf','~/.local/share/soon-siem-v3/soon-siem.py','~/.config/systemd/user/soon-siem-v3.service'])
def atomic(path,data):
    with tempfile.NamedTemporaryFile(mode='w',dir=path.parent,delete=False) as f:f.write(data)
    os.replace(f.name,path)
def dump(x):return json.dumps(x,ensure_ascii=False)
def clean(s):return ''.join(c if c.isprintable() else ' ' for c in str(s))[:150]
def ro(p):
    c=sqlite3.connect(p.as_uri()+'?mode=ro',uri=True,timeout=2)
    c.execute('pragma trusted_schema=off')
    c.execute('pragma query_only=on')
    return c
def api():
    c=http.client.HTTPConnection('127.0.0.1',18765,timeout=2)
    try:
        c.request('GET','/data',headers={'Authorization':'Bearer '+(V/'token').read_text().strip()})
        r=c.getresponse()
        if r.status!=200:raise ValueError('HTTP '+str(r.status))
        return json.load(r)
    finally:c.close()
def run(args):
    return sp.run(args,capture_output=True,timeout=5,text=True,errors='replace',env=dict(os.environ,LC_ALL='C'))
def auth(msg):
    if re.search(r'failed password|authentication failure|incorrect password|failed login|pam_unix.*auth.*failure',msg,re.I):return '인증 실패'
    if re.search(r'session opened for user root|USER=\s*root\s*;.*COMMAND=',msg,re.I):return '관리자 세션 또는 명령'
import urllib.request,gzip,csv,stat
class Countries:
    def __init__(self,p):
        self.db=ro(p)
        self.month=self.db.execute('select edition from meta').fetchone()[0]
    def get(self,ip):
        a=ipaddress.ip_address(ip)
        r=self.db.execute('select stop,cc from country where ver=? and start<=? order by start desc limit 1',(a.version,a.packed)).fetchone()
        if r and a.packed<=r[0] and r[1]!='ZZ':return {'country':{'iso_code':r[1]}}
def compile_geo(gz,path,month,minimum=10000):
    db=sqlite3.connect(path)
    try:
        db.executescript('create table meta(edition); create table country(ver integer,start blob,stop blob,cc text,primary key(ver,start)) without rowid;')
        db.execute('insert into meta values(?)',(month,))
        def blocks():
            with gzip.open(gz,'rt',encoding='utf-8-sig',newline='') as f:
                for n,row in enumerate(csv.reader(f)):
                    if n>3000000:raise ValueError('너무 큰 파일')
                    if not row:continue
                    a,b,cc=row
                    a,b=ipaddress.ip_address(a),ipaddress.ip_address(b)
                    if a.version!=b.version or a>b or not re.fullmatch('[A-Z]{2}',cc):raise ValueError('CSV 형식')
                    yield a.version,a.packed,b.packed,cc
        db.executemany('insert into country values(?,?,?,?)',blocks())
        if db.execute('select count(*) from country').fetchone()[0]<minimum:raise ValueError('불완전한 DB')
        db.commit()
    finally:db.close()
def update_geo():
    p=R/'country.sqlite'
    today=datetime.datetime.now(datetime.timezone.utc).date()
    for d in [today,today.replace(day=1)-datetime.timedelta(days=1)]:
        month=d.strftime('%Y-%m')
        if p.exists():
            old=Countries(p);old.db.close()
            if old.month>=month:
                print('DB-IP Lite ·',old.month);return True
        try:
            print('DB-IP Lite 국가 DB 설치 ·',month,flush=True)
            with tempfile.TemporaryDirectory(dir=R) as tmp:
                z=Path(tmp)/'ip.gz';dest=Path(tmp)/'country.sqlite'
                url='https://download.db-ip.com/free/dbip-country-lite-'+month+'.csv.gz'
                sp.run(["/usr/bin/curl","-q","--fail","--silent","--show-error","--proto","=https",
                        "--connect-timeout","10","--max-time","90","--max-filesize","64000000",
                        "--output",str(z),url],check=True)
                with z.open("rb") as probe:
                    if probe.read(2)!=bytes([31,139]):raise ValueError("gzip 파일이 아닙니다")
                compile_geo(z,dest,month)
                os.replace(dest,p)
                atomic(R/'ATTRIBUTION.txt','IP Geolocation by DB-IP · https://db-ip.com/ · CC BY 4.0 https://creativecommons.org/licenses/by/4.0/ · CSV converted to SQLite\n')
                return True
        except Exception as e:print('DB-IP 다운로드/변환 실패 ·',e)
    print('국가 DB 갱신 보류 · 나머지 감시는 계속 실행')
    return False
def file_state(p):
    try:
        st=p.stat()
        if not stat.S_ISREG(st.st_mode):return '종류 변경', '비정규 파일'
        if st.st_size>32*1024*1024:return '크기 제한',None
        with p.open('rb') as f:sig=hashlib.file_digest(f,'sha256').hexdigest()
        return '읽기 가능',sig+f':{st.st_uid}:{st.st_gid}:{st.st_mode}'
    except FileNotFoundError:return '없음','없음'
    except OSError:return '읽기 제한',None
def audit():
    cfg=DEFAULT|json.loads((R/'config.json').read_text())
    for s in cfg['files']:print(file_state(Path(s).expanduser())[0],s)
    print('현재 기준', {k:cfg[k] for k in ('repeat','denies','login','upload_mib_s','upload_seconds','notify')})
def when(v,now):
    if v is None:return now
    try:
        t=float(v)
        while t>1e11 and t<1e25:t/=1000
        return int(t)
    except (ValueError,OverflowError,TypeError):
        try:return int(datetime.datetime.fromisoformat(str(v)).timestamp())
        except (ValueError,OverflowError,OSError):return None
def notifytest():
    req=R/'test.request';ack=R/'test.result'
    ident=str(time.time_ns());atomic(req,ident)
    for _ in range(25):
        if ack.exists() and ack.read_text().startswith(ident+' '):
            print('알림 시험 ·',ack.read_text().split(' ',1)[1]);return
        time.sleep(1)
    req.unlink(missing_ok=True)
    print('알림 시험 응답 없음 · 서비스 상태 확인')
def verify_notice():
    p=R/'test.request'
    if not p.exists():return
    ident=p.read_text();p.unlink(missing_ok=True)
    if not ident.isdigit() or time.time()-int(ident)/1e9>30:return
    try:
        r=run(['notify-send','-a','Soon SIEM','-u','normal','SOON SIEM 4.1 · 알림 시험','테스트 성공 · 실제 보안 경보가 아닙니다.'])
        result='전송 요청 성공 · 화면 표시 확인' if r.returncode==0 else clean(r.stderr)
    except Exception as e:result=clean(e)
    atomic(R/'test.result',ident+' '+result)

class Monitor:
    def __init__(self):
        self.cfg=DEFAULT|json.loads((R/'config.json').read_text())
        self.db=sqlite3.connect(R/'events.db')
        self.db.executescript("""CREATE TABLE IF NOT EXISTS state(k TEXT PRIMARY KEY,v TEXT);
        CREATE TABLE IF NOT EXISTS incident(t INTEGER,level TEXT,kind TEXT,detail TEXT);
        CREATE INDEX IF NOT EXISTS inc_time ON incident(t);
        CREATE TABLE IF NOT EXISTS geo(t INTEGER,cc TEXT,n INTEGER,PRIMARY KEY(t,cc));
        CREATE TABLE IF NOT EXISTS apps(path TEXT PRIMARY KEY,last INTEGER);""")
        self.prev=None;self.high=0;self.samples=[];self.geo=None
        for path in [R/'GeoLite2-Country.mmdb',Path('/usr/share/GeoIP/GeoLite2-Country.mmdb'),Path('/var/lib/GeoIP/GeoLite2-Country.mmdb')]:
            if path.is_file():
                try:
                    import maxminddb
                    self.geo=maxminddb.open_database(str(path))
                    break
                except Exception:traceback.print_exc()
        if not self.geo and (R/'country.sqlite').exists():
            try:self.geo=Countries(R/'country.sqlite')
            except sqlite3.Error:traceback.print_exc()
    def edge(self,k,on,level,kind,detail):
        if on and not self.get('edge:'+k):self.alert(level,kind,detail,k,0)
        self.set('edge:'+k,on)
    def get(self,k,default=None):
        row=self.db.execute('select v from state where k=?',(k,)).fetchone()
        return json.loads(row[0]) if row else default
    def set(self,k,v):self.db.execute('replace into state values(?,?)',(k,dump(v)))
    def alert(self,level,kind,detail,key=None,cool=600):
        k='limit:'+(key or kind)
        if self.now-self.get(k,0)<cool:return
        self.set(k,self.now)
        self.db.execute('insert into incident values(?,?,?,?)',(self.now,level,kind,clean(detail)))
        if level in ('HIGH','MEDIUM'):self.pending.append((level,kind))
    def check(self,name,bad,detail,level='MEDIUM'):
        before=self.get('bad:'+name)
        if bad and not before:self.alert(level,name,detail,cool=60)
        if not bad and before:self.alert('INFO',name+' 복구',detail,cool=30)
        self.set('bad:'+name,bad)
        if bad:self.faults.append(name)
    def core(self,d):
        age=self.now-d['time']
        self.info['V3']=f'{age}초 전'
        self.check('수집 지연',not -5<=age<=40,self.info['V3'],'HIGH')
        if not -5<=age<=40:return
        self.info['Mullvad']=d['vpn']
        self.check('VPN 연결 확인',not d['vpn'].startswith('Connected'),d['vpn'],'HIGH')
        for name,status in d['services'].items():
            self.info[name]=status
            self.check(name,status!='active',status)
        for key,prefix in [('Suricata EVE','읽기 가능'),('연결 DB','최근')]:
            s=d['checks'].get(key,'미확인')
            self.info[key]=s
            self.check(key,not s.startswith(prefix) or bool(re.search('오류 [1-9]|대기 [1-9]',s)),s)
        self.info['테이블']=d['checks'].get('테이블 목록','미확인')
        self.counts=d['counts']
        self.series=[x/max(1,max(d['series'])) for x in d['series']]
        self.latest=[clean(str(x[2])+' · '+str(x[1])+' · '+str(x[3]))[:65] for x in d['events'][:5]]
    def firewall(self):
        p=V/'nft.txt'
        age=self.now-int(p.stat().st_mtime)
        names=sorted(p.read_text().splitlines())
        self.info['nft 목록']=f'{len(names)}개 · {age}초 전'
        self.check('nft 목록 갱신',not names or age>35 or age< -5,self.info['nft 목록'])
        old=self.get('tables',names)
        if names!=old:self.alert('MEDIUM','방화벽 테이블 변경',', '.join(sorted(set(names)^set(old))))
        self.set('tables',names)
    # SOON-RULES-42
    def ids(self):
        c=ro(V/'data.sqlite3')
        try:
            rows=list(c.execute("""select peer,level,msg,count(*) from events
              where src='Suricata' and t between ? and ? group by peer,level,msg""",(self.now-600,self.now)))
        finally:c.close()
        groups={}
        for peer,level,msg,n in rows:
            msg=str(msg)
            sid=msg.split(' · ',1)[0]
            k=(peer,level,sid)
            groups[k]=groups.get(k,0)+n
        active=[];quiet=0;medium=0;high=0
        previous=set(self.get('rules42_ids',[]))
        for (peer,level,sid),n in groups.items():
            dbip=level=='LOW' and sid in ('2063061','2063074')
            if dbip:quiet+=n
            threshold=1 if level=='HIGH' else 20 if dbip else self.cfg['repeat']
            if n<threshold:continue
            key=dump([peer,level,sid])
            active.append(key)
            if level=='HIGH':high+=1
            else:medium+=1
            if key in previous:continue
            detail=f'SID {sid[:32]} · {peer} · 10분 {n}회'
            if level=='HIGH':
                self.alert('HIGH','Suricata HIGH',detail,'high42:'+key,0)
            elif dbip:
                self.alert('MEDIUM','DB-IP 조회 급증',detail,'burst42:'+key,60)
            else:
                self.alert('MEDIUM','반복 IDS 경보',detail,'repeat42:'+key,60)
        self.set('rules42_ids',active)
        self.info['SIEM 규칙']='4.2 · SID + 통신쌍 + 등급'
        self.info['IDS 그룹']=f'HIGH {high} · 반복 {medium} · DB-IP LOW {quiet}건'
    def deny_rules(self,denied,targets):
        previous=self.get('rules42_denies',{})
        active={}
        vpn=self.info.get('Mullvad','')
        linked=vpn.startswith('Connected') and self.info.get('mullvad-daemon')=='active'
        for path in list(denied):
            ts=[t for t in denied[path] if self.now-300<t<=self.now+60]
            if not ts:
                del denied[path];targets.pop(path,None);continue
            denied[path]=ts[-1000:]
            targets[path]=[x for x in targets.get(path,[]) if self.now-300<x[0]<=self.now+60][-1000:]
            ips={x[1] for x in targets[path] if x[1]}
            isvpn=path=='/usr/bin/mullvad-daemon'
            if isvpn:self.info['Mullvad 차단']=f'5분 {len(ts)}행 · 목적지 {len(ips)}개'
            if len(ts)<self.cfg['denies']:continue
            level='MEDIUM'
            kind='앱 반복 차단'
            if isvpn:
                if not linked:
                    if vpn.startswith('Disconnected') or self.info.get('mullvad-daemon') in ('failed','inactive'):
                        level='HIGH';kind='Mullvad 차단 및 VPN 중단'
                    else:kind='Mullvad 차단 및 상태 미확인'
                elif len(ts)>=50 or len(ips)>=5:kind='Mullvad 대량 또는 다중 목적지 차단'
                elif len(targets[path])==len(ts) and all(x[1] for x in targets[path]) and len(ips)==1:
                    level='LOW';kind='Mullvad 단일 목적지 재시도 추정'
            active[path]=[level,kind]
            if previous.get(path)!=active[path]:
                self.alert(level,kind,f'{path} · 5분 {len(ts)}행 · 목적지 {len(ips)}개','app42:'+path+kind,60)
        self.set('rules42_denies',active);self.set('rules42_targets',targets)
        self.set('denied',denied)
    def connections(self):
        c=ro(H/'opensnitch.db')
        try:
            cols=[x[1] for x in c.execute('pragma table_info(connections)')]
            names={re.sub('[^a-z0-9]','',x.lower()):x for x in cols}
            def field(*keys):
                return next(('"'+names[k].replace('"','""')+'"' for k in keys if k in names),"''")
            app=field('processpath','process','executable','binary','path')
            dst=field('dstip','destinationip','remoteip','destip','destination','dsthost')
            if app=="''" or dst=="''":raise ValueError('열 확인 필요 '+','.join(cols))
            newest=c.execute('select coalesce(max(rowid),0) from connections').fetchone()[0]
            pos=self.get('ospos')
            first=pos is None or pos>newest
            if first:pos=max(0,newest-5000)
            stampcol=field('time','timestamp') if 'time' in names or 'timestamp' in names else 'NULL'
            rows=list(c.execute(f'select rowid,{app},{dst},action,{stampcol} from connections where rowid>? order by rowid limit 5000',(pos,)))
        finally:c.close()
        denied=self.get('denied',{})
        targets=self.get('rules42_targets',{})
        badtime=0
        for rid,path,ip,act,stamp in rows:
            path=clean(path or '');ip=clean(ip or '')
            if path:
                added=self.db.execute('insert or ignore into apps values(?,?)',(path,self.now)).rowcount
                if not added:self.db.execute('update apps set last=? where path=?',(self.now,path))
                if added and not first:self.alert('LOW','처음 관찰한 통신 앱',path+' · '+clean(act),cool=0)
            if first:continue
            at=when(stamp,self.now)
            if at is None or at>self.now+60:
                badtime+=1;continue
            if str(act).lower() in ('deny','reject','drop','block') and at>self.now-300:
                denied.setdefault(path,[]).append(at)
                try:target=str(ipaddress.ip_address(ip))
                except ValueError:target=''
                targets.setdefault(path,[]).append([at,target])
            if self.geo:
                try:
                    addr=ipaddress.ip_address(ip)
                    if not addr.is_global:continue
                    cc=(self.geo.get(ip) or {}).get('country',{}).get('iso_code')
                    if cc:self.db.execute('insert into geo values(?,?,1) on conflict(t,cc) do update set n=n+1',(at//3600*3600,cc))
                except ValueError:pass
        if badtime:self.info['통신 시각 오류']=str(badtime)
        if stampcol=='NULL':self.info['차단 시간']='수집 시각 기준'
        self.deny_rules(denied,targets)
        self.set('ospos',rows[-1][0] if rows else pos)
        self.info['OpenSnitch']=('기준선 ' if first else '새 행 ')+str(len(rows))+'건'
    def traffic(self):
        p=Path('/sys/class/net/wg0-mullvad/statistics')
        rx,tx=[int((p/(x+'_bytes')).read_text()) for x in ('rx','tx')]
        self.rate(time.monotonic(),rx,tx)
    def rate(self,t,rx,tx):
        prev=self.prev;self.prev=(t,rx,tx)
        if not prev or not 0<t-prev[0]<25 or tx<prev[2] or rx<prev[1]:
            self.high=0;self.info['VPN 속도']='측정 중';return
        dt=t-prev[0];up=(tx-prev[2])/dt/1048576
        self.info['VPN 속도']=f'↓ {(rx-prev[1])/dt/1048576:.2f}   ↑ {up:.2f} MiB/s'
        limit=max(self.cfg['upload_mib_s'],4*statistics.median(self.samples) if len(self.samples)>=30 else 0)
        if up>=limit:
            self.high+=dt
        else:
            self.high=0;self.samples=(self.samples+[up])[-120:]
        self.edge('upload',self.high>=self.cfg['upload_seconds'],'MEDIUM','지속 업로드',self.info['VPN 속도'])
        self.info['업로드 기준']=f"{limit:.1f} MiB/s · {self.cfg['upload_seconds']}초 지속" 
    def integrity(self):
        unavailable=[];missing=[]
        for path in self.cfg['files']:
            label,sig=file_state(Path(path).expanduser())
            k='file:'+path
            if sig is None:
                unavailable.append(Path(path).name)
                if self.get(k) not in (None,'없음') and path not in self.get('lost',[]):self.alert('MEDIUM','파일 접근 상실',path,k,60)
                continue
            if sig=='없음':missing.append(Path(path).name)
            if self.get(k,sig)!=sig:self.alert('MEDIUM','파일 변경',path,k,60)
            self.set(k,sig)
        self.set('lost',[s for s in self.cfg['files'] if Path(s).name in unavailable])
        self.set('unreadable',unavailable);self.set('missing',missing)
    def journal(self):
        cur=self.get('cursor')
        args=['journalctl','-q','--no-pager','-o','json','--output-fields=MESSAGE,SYSLOG_IDENTIFIER']
        for name in ['sudo','su','sshd','sshd-session','login','gdm-password','polkitd']:args+=['-t',name]
        r=run(args+(['--after-cursor='+cur] if cur else ['--since=-5min']))
        if r.returncode:
            self.set('cursor',None);raise ValueError('journal 접근 또는 커서 확인')
        failures=[t for t in self.get('fail',[]) if self.now-300<t<=self.now+60]
        for line in r.stdout.splitlines():
            x=json.loads(line);kind=auth(str(x.get('MESSAGE','')))
            if kind:
                t=int(x['__REALTIME_TIMESTAMP'])//1000000
                if kind=='인증 실패' and self.now-300<t<=self.now+60:failures.append(t)
                self.alert('LOW' if kind=='인증 실패' else 'INFO',kind,str(x.get('SYSLOG_IDENTIFIER',''))+' '+time.strftime('%H:%M:%S',time.localtime(t)),cool=0)
            self.set('cursor',x['__CURSOR'])
        self.set('fail',failures[-500:])
        self.edge('auth',len(failures)>=self.cfg['login'],'HIGH','인증 실패 집중',f'5분간 {len(failures)}건')
        self.info['인증 로그']=f'5분 실패 {len(failures)}건' if self.get('cursor') else '기록 없음 또는 권한 제한'
    def report(self,days):
        since=self.now-days*86400
        result=[f'SOON SIEM  •  최근 {days}일',time.strftime('%F %T %Z'), 'V4 탐지 기록 (설치 이후 수집분)']
        for level,kind,n in self.db.execute('select level,kind,count(*) from incident where t>=? group by level,kind order by 3 desc',(since,)):
            result.append(f'{level:7} {n:5}  {kind}')
        result+=['','감시 상태']+[f'{k}  {v}' for k,v in self.info.items()]
        result+=['','최근 기록']
        for t,l,k,d in self.db.execute('select * from incident where t>=? order by rowid desc limit 50',(since,)):
            result.append(f'{time.strftime("%m-%d %H:%M",time.localtime(t))} {l} {k}  {d}')
        atomic(R/f'report-{days}d.txt','\n'.join(result)+'\n')
    def step(self):
        self.now=int(time.time());self.pending=[];self.faults=[];self.info={}
        self.counts={};self.series=[];self.latest=[]
        jobs=[('V3 API',lambda:self.core(api())),('nft',self.firewall),('IDS',self.ids),('통신 DB',self.connections),('VPN 통계',self.traffic),('저널',self.journal)]
        hourly=self.get('hour')!=self.now//3600
        if self.now-self.get('scan',0)>=60:jobs.append(('파일 검사',self.integrity));self.set('scan',self.now)
        for name,fn in jobs:
            try:
                fn();self.check(name+' 접근',False,'정상')
            except Exception as e:
                self.info[name]=clean(str(e))[:60]
                self.check(name+' 접근',True,self.info[name])
        self.info['파일 읽기 제한']=', '.join(self.get('unreadable',[])) or '없음'
        self.info['미생성 파일']=', '.join(self.get('missing',[])) or '없음'
        self.info['국가 분석']=('DB-IP.com Lite · '+self.geo.month if isinstance(self.geo,Countries) else '로컬 MMDB 사용' if self.geo else '로컬 DB 없음')
        verify_notice()
        if hourly:
            cutoff=self.now-self.cfg['retention']*86400
            for table,col in [('incident','t'),('geo','t'),('apps','last')]:self.db.execute(f'delete from {table} where {col}<?',(cutoff,))
            self.db.execute("delete from state where k like 'limit:%' and cast(v as integer)<?",(cutoff,))
        rows=list(self.db.execute('select * from incident order by rowid desc limit 25'))
        severity=dict(self.db.execute("select level,count(distinct kind) from incident where t>=? group by level",(self.now-3600,)))
        score=min(100,25*severity.get('HIGH',0)+8*severity.get('MEDIUM',0)+min(30,len(self.faults)*10))
        geo=list(self.db.execute('select cc,sum(n) from geo where t>=? group by cc order by 2 desc limit 6',(self.now-86400,)))
        info=dict(ts=self.now,score=score,faults=self.faults,checks=self.info,counts=self.counts,series=self.series,
                  events=[time.strftime('%m/%d %H:%M',time.localtime(t))+' '+l+' · '+k+' · '+d for t,l,k,d in rows],
                  latest=self.latest,geo=geo)
        self.db.commit()
        atomic(R/'status.json',dump(info))
        if hourly:
            self.report(1);self.report(7);self.set('hour',self.now//3600);self.db.commit()
        queue=self.get('queue',[])
        for item in self.pending:
            if list(item) not in queue:queue.append(list(item))
        self.set('queue',queue if self.cfg['notify'] else [])
        self.db.commit()
        if queue and self.cfg['notify'] and self.now-self.get('notice',0)>=30:
            self.set('notice',self.now)
            try:
                r=run(['notify-send','-a','Soon SIEM','-u','critical' if any(x[0]=='HIGH' for x in queue) else 'normal','SOON SIEM · 확인 필요',html.escape(' · '.join(k for l,k in queue[:4]))])
                if r.returncode:print('notify-send:',r.stderr[:100])
                else:self.set('queue',[])
            except (OSError,sp.TimeoutExpired):print('알림 전송 불가')
        self.db.commit()
        return info

BAR=r'''
local path=noctalia.expandPath("~/.local/share/soon-siem-v4/status.json")
function update()
  noctalia.setUpdateInterval(5000)
  local raw=noctalia.readFile(path)
  local d=raw and noctalia.json.decode(raw)
  if not d or math.abs(os.time()-d.ts)>45 then
    barWidget.setText("SIEM OFF")
    barWidget.setColor("#F48986")
    barWidget.setTooltip("V4 수집 중단 또는 지연")
    return
  end
  local warn=#d.faults>0
  barWidget.setText("SIEM "..d.score..(warn and " !" or ""))
  barWidget.setColor(d.score>=50 and "#F48986" or (warn or d.score>0) and "#EDB960" or "#64D9BB")
  barWidget.setTooltip("확인 우선순위 "..d.score.."/100 · HIGH "..(d.counts.HIGH or 0).." (V3 24h)\n"..table.concat(d.faults,", ").."\n클릭 · 보안 관제")
end
function onClick()
  noctalia.togglePanel("soon/siem:dashboard")
end
'''
PANEL=r'''
local path=noctalia.expandPath("~/.local/share/soon-siem-v4/status.json")
local ticks=0
local tab=1
local function label(s,c,n)
  return ui.label({text=tostring(s),fontSize=n or 13,color=c or "on_surface"})
end
local function card(rows)
  return ui.column({fill="surface_container",padding=14,radius=14,gap=8},rows)
end
local function btn(t,fn)
  return ui.button({text=t,onClick=fn,variant="ghost",controlSize="sm"})
end
function refresh()
  local raw=noctalia.readFile(path)
  local d=raw and noctalia.json.decode(raw)
  if not d then panel.render(label("수집기 대기 중","error")) return end
  local age=os.time()-d.ts
  local c=d.counts
  local parts={}
  local function add(x) table.insert(parts,x) end
  if tab==1 then
    add(card({
      label("확인 우선순위   "..d.score.." / 100",d.score>=50 and "error" or "primary",19),
      label("1시간 탐지 종류 + 현재 수집 장애","on_surface_variant"),
      label("24h   HIGH "..(c.HIGH or 0).."    MED "..(c.MEDIUM or 0).."    LOW "..(c.LOW or 0)),
      label(d.checks.Mullvad or "VPN 미확인","primary"),
      label(d.checks["VPN 속도"] or "속도 미확인")
    }))
    for _,v in ipairs(d.faults) do add(label("!  "..v,"error")) end
    if #d.series==24 then
      add(card({label("SURICATA   /   최근 24시간","primary"),ui.graph({values=d.series,height=64})}))
    end
    add(label("목적지 국가  /  최근 24시간 · 연결 행 수","primary"))
    add(label(d.checks["국가 분석"],"on_surface_variant",12))
    if #d.geo==0 then add(label("표시할 기록 없음")) end
    for _,v in ipairs(d.geo) do
      add(label(v[1].."  "..string.rep("▰",math.ceil(v[2]*14/d.geo[1][2])).."  "..v[2]))
    end
    add(label("최근 V3 이벤트","primary"))
    for _,v in ipairs(d.latest) do add(label(v)) end
  elseif tab==2 then
    if #d.events==0 then add(label("아직 V4 탐지 기록 없음")) end
    for _,v in ipairs(d.events) do
      add(card({label(v,string.find(v," HIGH ") and "error" or "on_surface")}))
    end
  else
    local keys={}
    for k in pairs(d.checks) do table.insert(keys,k) end
    table.sort(keys)
    for _,k in ipairs(keys) do add(card({label(k,"primary"),label(d.checks[k])})) end
  end
  panel.render(ui.column({flexGrow=1,gap=10},{
    ui.row({align="center",gap=8},{
      ui.label({text="SOON   /   SIEM 4.1",fontWeight="bold",fontSize=17,flexGrow=1}),
      label(math.abs(age)>45 and "지연 · 이전 기록" or age.."초 전",math.abs(age)>45 and "error" or "primary"),
      ui.button({glyph="close",onClick="closePanel",variant="ghost"})
    }),
    ui.row({gap=8},{btn("요약","overview"),btn("탐지 기록","history"),btn("수집 상태","health")}),
    ui.scroll({flexGrow=1,gap=8},parts)
  }))
end
function overview() tab=1 refresh() end
function history() tab=2 refresh() end
function health() tab=3 refresh() end
function onOpen() ticks=0 panel.setWantsSecondTicks(true) refresh() end
function update() ticks=ticks+1 if ticks>=5 then ticks=0 refresh() end end
function closePanel() panel.close() end
'''
SERVICE="""[Unit]
Description=Soon SIEM V4 local analytics
Wants=soon-siem-v3.service
After=soon-siem-v3.service

[Service]
ExecStart=/usr/bin/python3 -I -u %h/.local/share/soon-siem-v4/soon-siem-v4.py serve
Restart=on-failure
RestartSec=10
UMask=0077
NoNewPrivileges=yes
Nice=8

[Install]
WantedBy=default.target
"""
def ctl(*args,strict=True):
    return sp.run(['systemctl','--user',*args],check=strict)
def restore():
    if not (R/'installed').exists():sys.exit('V4 설치 기록 없음')
    ctl('disable','--now',UNIT,strict=False)
    for f in ('status.luau','panel.luau'):
        atomic(P/f,(R/('original-'+f)).read_text())
    if U.exists() and U.read_text()==SERVICE:U.unlink()
    ctl('daemon-reload')
    (R/'installed').unlink()
    print('V3 위젯 복원 · V4 데이터 및 보고서는 보존')
def install():
    m=tomllib.loads((P/'plugin.toml').read_text())
    if m.get('id')!='soon/siem' or not any(e['id']=='dashboard' and e['entry']=='panel.luau' for e in m.get('panel',[])):
        sys.exit('V3 dashboard 패널이 필요해. 변경 없이 중단.')
    try:api()
    except Exception as e:sys.exit(f'V3 수집기 확인 필요 · {e} · systemctl --user restart soon-siem-v3')
    if U.exists() and U.read_text()!=SERVICE:sys.exit('동일 이름의 다른 서비스가 있어 중단')
    for f in ('status.luau','panel.luau'):
        if not (R/'installed').exists():atomic(R/('original-'+f),(P/f).read_text())
    if not (R/'config.json').exists():atomic(R/'config.json',json.dumps(DEFAULT,ensure_ascii=False,indent=2))
    if (R/'soon-siem-v4.py').exists() and not (R/'pre41').exists():
        backup=R/'pre41';backup.mkdir()
        for f in [R/'soon-siem-v4.py',R/'config.json',P/'panel.luau',P/'status.luau']:shutil.copy2(f,backup/f.name)
    try:update_geo()
    except Exception as e:print('GeoIP 확인 필요 ·',clean(e))
    atomic(R/'soon-siem-v4.py',Path(__file__).read_text())
    U.parent.mkdir(parents=True,exist_ok=True)
    atomic(U,SERVICE)
    atomic(R/'installed','4')
    start=time.time_ns()
    ctl('daemon-reload');ctl('enable',UNIT);ctl('restart',UNIT)
    for _ in range(50):
        time.sleep(.5)
        if (R/'status.json').exists() and (R/'status.json').stat().st_mtime_ns>start:break
    else:sys.exit('V4 첫 수집 미확인 · journalctl --user -u soon-siem-v4 -n 30 --no-pager')
    atomic(P/'panel.luau',PANEL);atomic(P/'status.luau',BAR)
    print('V4 수집 확인 · SIEM 클릭')
    show();audit();notifytest()
def show():
    d=json.loads((R/'status.json').read_text())
    print('수집 경과',int(time.time())-d['ts'],'초 · 우선순위',d['score'],'· 확인 필요',d['faults'])
    for k,v in d['checks'].items():print(k,'·',v)
def test():
    global R,H,V,api,run
    with tempfile.TemporaryDirectory() as tmp:
        H=Path(tmp);R=H/'v4';V=H/'v3';R.mkdir();V.mkdir()
        watched=H/'watch'
        watched.write_text('1')
        atomic(R/'config.json',dump(dict(files=[str(watched)],notify=False)))
        atomic(V/'nft.txt','table inet filter')
        t=int(time.time())
        c=sqlite3.connect(V/'data.sqlite3')
        c.execute('create table events(src,t,peer,level,msg)')
        c.executemany("insert into events values('Suricata',?,'demo','HIGH','1 · test')",[(t,)]*3)
        c.executemany("insert into events values('Suricata',?,'demo','LOW','2 · test')",[(t,)]*3);c.commit()
        o=sqlite3.connect(H/'opensnitch.db')
        o.execute('create table connections(process_path,dst_ip,action)')
        o.execute("insert into connections values('old','192.0.2.1','allow')");o.commit()
        data=dict(time=t,vpn='Connected',services={'opensnitchd':'active'},checks={'Suricata EVE':'읽기 가능','연결 DB':'최근 1행'},counts={'HIGH':3},series=[0]*23+[3],events=[])
        api=lambda:data
        run=lambda args:sp.CompletedProcess(args,0,'' if any('cursor' in x for x in args) else '\n'.join(dump(dict(MESSAGE='Failed password',__REALTIME_TIMESTAMP=t*1000000,__CURSOR=str(i))) for i in range(5)))
        m=Monitor();m.traffic=lambda:None
        assert m.step()['series'][-1]==1
        assert not m.faults
        assert m.db.execute("select count(*) from incident where kind='처음 관찰한 통신 앱'").fetchone()[0]==0
        watched.write_text('2');m.set('scan',0)
        data['vpn']='Disconnected'
        o.executemany("insert into connections values('new','192.0.2.2','deny')",[()]*10);o.commit()
        os.utime(V/'nft.txt',(t-120,t-120))
        m.step();m.step()
        for i in range(8):m.rate(10+i*5,0,i*32*1048576)
        kinds=dict(m.db.execute('select kind,count(*) from incident group by kind'))
        for k in ['반복 IDS 경보','Suricata HIGH','인증 실패 집중','파일 변경','VPN 연결 확인','앱 반복 차단','지속 업로드','처음 관찰한 통신 앱','nft 목록 갱신']:
            assert kinds.get(k)==1,(k,kinds)
        assert (R/'report-7d.txt').exists()
        assert when('2026-01-01T00:00:00Z',t)==1767225600
        assert when('1767225600000',t)==1767225600
        assert when('bad',t) is None
        with gzip.open(R/'fixture.gz','wt') as out:out.write('8.8.8.0,8.8.8.255,US\n2001:db8::,2001:db8::ff,KR\n')
        compile_geo(R/'fixture.gz',R/'country.sqlite','test',2)
        loc=Countries(R/'country.sqlite')
        assert loc.get('8.8.8.255')['country']['iso_code']=='US' and loc.get('8.8.9.0') is None
        assert loc.get('2001:db8::1')['country']['iso_code']=='KR'
        m.geo=loc
        o.execute("insert into connections values('new','8.8.8.8','allow')");o.commit()
        assert m.step()['geo']==[('US',1)]
        m.now+=700
        m.edge('simulation',True,'MEDIUM','시험','1')
        m.now+=700
        m.edge('simulation',True,'MEDIUM','시험','2')
        assert m.db.execute("select count(*) from incident where kind='시험'").fetchone()[0]==1
        atomic(R/'test.request',str(time.time_ns()));verify_notice()
        assert '성공' in (R/'test.result').read_text()
        loc.db.close()
        m.db.close();c.close();o.close()
        print('PASS · 탐지 9종 / 중복 억제 / 보고서 / SQLite / GeoIP 샘플 / 모의 알림')
if __name__=='__main__':
    command=sys.argv[1] if len(sys.argv)>1 else 'help'
    if command=='test':test();sys.exit()
    if os.geteuid()==0:sys.exit('sudo 없이 실행')
    R.mkdir(parents=True,exist_ok=True,mode=0o700)
    if command=='install':
        sp.run([sys.executable,'-I',__file__,'test'],check=True)
        install()
    elif command=='serve':
        lock=(R/'lock').open('w');fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        m=Monitor()
        while True:
            start=time.monotonic()
            try:m.step()
            except Exception:
                m.db.rollback();traceback.print_exc();raise
            time.sleep(max(1,5-time.monotonic()+start))
    elif command=='status':show()
    elif command=='audit':audit()
    elif command=='notify-test':notifytest()
    elif command=='geo-update':
        if update_geo():ctl('restart',UNIT)
    elif command=='rollback41':
        b=R/'pre41'
        if not all((b/f).is_file() for f in ['soon-siem-v4.py','panel.luau','status.luau']):sys.exit('복구용 V4 백업 없음')
        for f in [R/'soon-siem-v4.py',P/'panel.luau',P/'status.luau']:
            atomic(f,(b/f.name).read_text())
        ctl('restart',UNIT)
    elif command=='restore':restore()
    elif command=='report':
        m=Monitor();m.now=int(time.time());m.info=json.loads((R/'status.json').read_text())['checks']
        for days in (1,7):m.report(days)
        print((R/'report-1d.txt').read_text())
    else:print('python3 soon-siem-v4.py install | status | report | audit | notify-test | geo-update | rollback41 | test')
