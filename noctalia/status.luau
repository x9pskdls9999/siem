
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
