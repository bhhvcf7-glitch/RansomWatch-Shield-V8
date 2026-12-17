"use strict";
const $ = id => document.getElementById(id);
let source = "lab", token = "", state = null, updating = false;
function display(id, value) { $(id).textContent = value; }
function elem(tag, content, className) {
  const el = document.createElement(tag);
  el.textContent = content;
  if (className) el.className = className;
  return el;
}
function drawChart(points) {
  const visible = points.slice(-30);
  if (!visible.length) {
    $("line").setAttribute("points", ""); $("area").setAttribute("d", "");
    $("markers").replaceChildren(); $("emptyChart").style.display = ""; return;
  }
  $("emptyChart").style.display = "none";
  const coords = visible.map((p, i) => [44 + i * 578 / Math.max(1, visible.length - 1), 220 - p.score * 2]);
  $("line").setAttribute("points", coords.map(p => p.join(",")).join(" "));
  $("area").setAttribute("d", "M" + coords.map(p => p.join(" ")).join(" L") + " L" + coords.at(-1)[0] + " 220 L44 220 Z");
  $("markers").replaceChildren(...coords.map(([x,y]) => {
    const c = document.createElementNS("http://www.w3.org/2000/svg","circle");
    c.setAttribute("cx",x); c.setAttribute("cy",y); c.setAttribute("r","3"); c.setAttribute("fill","#51e0d1"); return c;
  }));
}
function render() {
  const s = state, lab = s.lab, f = s.latest[source];
  display("connection", "Local dashboard connected");
  display("sensor", "Directory sensor: " + s.sensor.status + " · " + s.sensor.files + " indexed entries");
  display("audit", s.audit_count + " audit entries");
  display("risk", f ? f.score : "—");
  display("severity", f ? f.severity.toUpperCase() + (f.complete ? "" : " · INCOMPLETE") : "NO DATA");
  $("severity").className = f ? f.severity : "";
  $("riskbar").style.width = (f?.score || 0) + "%";
  $("riskbar").style.background = f?.score >= 70 ? "#fc777e" : f?.score >= 45 ? "#ffb761" : "#51e0d1";
  display("operations", s.total[source].toLocaleString());
  display("alerts", s.incidents[source]);
  display("scope", source === "lab" ? "Synthetic event batches" : "Read-only observed changes");
  display("response", source === "live" ? "Observe only" : lab.contained ? "Contained" : lab.active ? "Running" : "Ready");
  display("responseNote", source === "live" ? "No process attribution" : "Lab containment only");
  drawChart(s.series.filter(p => p.source === source));
  const signalRows = (f?.evidence || []).map(e => {
    const row = elem("div", "", "signal");
    row.append(elem("span", e.signal + " · " + e.observed), elem("b", "+" + e.points));
    return row;
  });
  $("signals").replaceChildren(...(signalRows.length ? signalRows : [elem("p","No contributing indicators.")]));
  display("recommendation", f?.recommendation || "Start a scenario or configure a directory sensor.");
  const rows = s.alerts.filter(a => a.source === source).map(a => {
    const tr = document.createElement("tr");
    [a.time.slice(11,19), a.severity.toUpperCase(), a.score, a.message, a.action].forEach((v,i)=>tr.append(elem("td",v,i===1?a.severity:"")));
    return tr;
  });
  if (!rows.length) {
    const row = document.createElement("tr"), td = elem("td","No high-severity alerts for this source.");
    td.colSpan = 5; row.append(td); rows.push(row);
  }
  $("incidentRows").replaceChildren(...rows);
  $("auto").checked = lab.auto;
  document.querySelectorAll("[data-scenario]").forEach(b => b.disabled = lab.active || updating);
  display("labStatus", lab.contained ? "Contained: " + lab.skipped_batches + " future synthetic batches withheld." : lab.active ? "Running " + lab.scenario + "..." : "Ready · select a scenario to run.");
}
async function refresh() {
  try {
    const r = await fetch("/api/status",{cache:"no-store"});
    if (!r.ok) throw new Error("Connection error");
    state = await r.json(); render();
  } catch { display("connection","Dashboard disconnected · retrying"); }
}
async function post(path, data) {
  if(updating) return;
  updating = true;
  try {
    if(!token) {
      const session = await fetch("/api/session");
      token = (await session.json()).token;
    }
    const res = await fetch(path,{method:"POST",headers:{"Content-Type":"application/json","X-Session-Token":token},body:JSON.stringify(data)});
    if(!res.ok) throw new Error("Request rejected");
    state=await res.json(); render();
  } catch { display("labStatus","Request failed. Ensure the local server is running and retry."); }
  finally { updating=false; }
}
document.querySelectorAll("[data-scenario]").forEach(b=>b.addEventListener("click",()=>{changeSource("lab");post("/api/lab",{scenario:b.dataset.scenario});}));
$("auto").addEventListener("change",e=>post("/api/policy",{auto:e.target.checked}));
function changeSource(next) {
  source=next; $("sourceLab").classList.toggle("selected",source==="lab"); $("sourceLive").classList.toggle("selected",source==="live"); if(state) render();
}
$("sourceLab").addEventListener("click",()=>changeSource("lab"));
$("sourceLive").addEventListener("click",()=>changeSource("live"));
refresh(); setInterval(refresh,1000);
