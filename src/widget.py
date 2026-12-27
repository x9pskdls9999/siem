#!/usr/bin/env python3
"""Noctalia 5.8 bar plugin for Soon SIEM V3. No root or pip."""
import sys, os, time, json, subprocess, http.client, tomllib, re
from pathlib import Path
os.umask(0o077)
root=Path.home()/'.local/share/soon-siem-v3'
app=root/'soon-siem.py'
base=root/'noctalia-source'
dest=base/'siem'
source='soon-siem-local'
plugin='soon/siem'
widget=plugin+':status'
bar='bar.default.end'
manifest="""id = "soon/siem"
name = "Soon SIEM"
description = "Local SIEM status and 24-hour high severity count"
author = "soon"
version = "1.0.0"
plugin_api = 63

[[widget]]
id = "status"
entry = "status.luau"
"""
lua=r'''
local root = noctalia.expandPath("~/.local/share/soon-siem-v3")
local function draw(color, text, tip)
    barWidget.setText(text)
    barWidget.setColor(color)
    barWidget.setTooltip(tip .. "\n클릭 · 관제 대시보드 열기")
end
local function fail()
    draw("#F48787","SIEM OFF","수집기 또는 위젯 연결 실패")
end
function update()
    noctalia.setUpdateInterval(10000)
    local started = noctalia.runAsync({"/usr/bin/python3","-I",root .. "/widget.py","read"},function(r)
        if r.exitCode ~= 0 or r.timedOut then fail() return end
        local color,label,tip=string.match(r.stdout,"^(#%x%x%x%x%x%x)|([^|]+)|(.+)")
        if not color then fail() return end
        draw(color,label,tip)
    end,4000)
    if not started then fail() end
end
function onClick()
    noctalia.runAsync({"/usr/bin/python3","-I",root .. "/soon-siem.py","open"})
end
'''
def summary(d):
    age=int(time.time()-d['time'])
    if age>40 or age< -5:return '#F48787|SIEM LAG|수집 시각 확인 · %d초 차이'%age
    counts=d['counts']
    high=int(counts.get('HIGH',0))
    medium=int(counts.get('MEDIUM',0))
    eve=d['checks'].get('Suricata EVE','확인 불가')
    issues=[]
    if not d['vpn'].startswith('Connected'):issues.append('VPN')
    for name,val in d['services'].items():
        if val!='active':issues.append(name)
    if not eve.startswith('읽기 가능') or re.search(r'오류 [1-9]|대기 [1-9]',eve):issues.append('EVE')
    n=sum(int(i) for i in d['series'])
    color='#F48787' if high else '#F2BD69' if issues else '#64D9BB'
    label=f'SIEM {high}'+(' !' if issues else '')
    tip=[f'최근 24시간 · HIGH {high} / MEDIUM {medium}',f'Suricata 경보 {n}건 · 반복 {len(d["repeats"])}개 표시',f'VPN · {d["vpn"]}',f'EVE · {eve}', '확인 필요 · '+', '.join(issues) if issues else '감시 서비스 실행 중',f'수집 {age}초 전']
    return color+'|'+label+'|'+'\n'.join(tip)
def read():
    c=http.client.HTTPConnection('127.0.0.1',18765,timeout=2)
    try:
        token=(root/'token').read_text().strip()
        c.request('GET','/data',headers={'Authorization':'Bearer '+token})
        res=c.getresponse()
        if res.status!=200:return f'#F48787|SIEM OFF|HTTP {res.status}'
        return summary(json.load(res))
    except (OSError,ValueError,KeyError,TypeError,http.client.HTTPException):
        return '#F48787|SIEM OFF|수집기에 연결할 수 없음'
    finally:c.close()
def msg(*args):
    for n in range(3):
        try:
            p=subprocess.run(['noctalia','msg',*args],capture_output=True,text=True,timeout=10)
            out=p.stdout.strip()
            if p.returncode==0 and not out.lower().startswith('error:'):return out
            error=p.stderr.strip() or out
        except subprocess.TimeoutExpired:error='timeout'
        if 'temporarily unavailable' not in error.lower() and error!='timeout':break
        time.sleep(1)
    raise SystemExit('Noctalia '+args[0]+' · '+error)
def current():
    items=tomllib.loads('items = '+msg('config-get',bar))['items']
    if not isinstance(items,list) or not all(isinstance(i,str) for i in items):sys.exit('상단 바 형식 확인 필요')
    return items
def apply(items):
    msg('config-set',bar,json.dumps(items,ensure_ascii=False))
    time.sleep(.4)
    if current()!=items:sys.exit('상단 바 설정 저장 확인 필요')
def install():
    if not app.is_file() or not (root/'token').exists():sys.exit('Soon SIEM V3 설치 경로 확인 필요')
    items=current()
    if widget not in items:
        (root/('bar-backup-'+str(time.time_ns())+'.json')).write_text(json.dumps(items))
    dest.mkdir(parents=True,exist_ok=True)
    (root/'widget.py').write_bytes(Path(__file__).read_bytes())
    (dest/'status.luau').write_text(lua)
    (dest/'plugin.toml').write_text(manifest)
    if source not in msg('plugins','source','list'):
        msg('plugins','source','add',source,'path',str(base))
    for _ in range(10):
        if plugin in msg('plugins','list'):break
        time.sleep(.5)
    else:sys.exit('플러그인 검색 지연 · 잠시 후 설치 명령 재실행')
    print(msg('plugins','enable',plugin))
    time.sleep(1)
    items=current()
    if widget not in items:
        idx=next((i+1 for i,x in enumerate(items) if 'network-monitor:' in x),0)
        items.insert(idx,widget)
        apply(items)
    print('상단 바 등록 확인 ·',read())
def remove():
    items=current()
    if widget in items:apply([i for i in items if i!=widget])
    if plugin in msg('plugins','list'):msg('plugins','disable',plugin)
    if source in msg('plugins','source','list'):msg('plugins','source','remove',source)
    print('위젯 등록 해제 · SIEM 수집기는 유지')
if __name__=='__main__':
    if os.geteuid()==0:sys.exit('sudo 없이 실행해줘.')
    cmd=sys.argv[1] if len(sys.argv)>1 else 'install'
    if cmd=='read':print(read(),end='')
    elif cmd=='install':install()
    elif cmd=='remove':remove()
    else:sys.exit('install | read | remove')
