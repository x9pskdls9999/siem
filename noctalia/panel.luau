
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
