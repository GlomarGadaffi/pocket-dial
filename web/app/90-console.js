/* 90-console: how the box is doing, and the tools a helper asks for: SIP messages, a capture, the crash report,
   syslog. Core owns the trace polling (startTrace, stopTrace, sig.trace*). Helpers mnt*: 84-updates.js.
   Routes: GET /api/pcap, GET and POST /api/syslog, GET /api/coredump(/info), POST /api/coredump/erase. */
var CON_TRACE_MAX=200;
var conKey="",conSeq=-1;

/* rows: [label, value]. Values are text from the box. */
function conRows(id,rows){
var dl=$(id);
dl.textContent="";
rows.forEach(r=>{dl.append(dom("div",{class:"kvrow"},dom("dt",{text:r[0]}),dom("dd",{text:mntText(r[1])})));});
}
function conRender(){
var d=sig.status.get(),bad=healthNow();
sig.admin.get();
if(!d||$("sec-console").hidden)return;
var rows=[["Running for",d.uptime===undefined?"":fmtUptime(d.uptime)],["Address",d.ip],["Phone port (SIP)",d.port],["Version",d.version],["Phones connected",String(d.clientCount||0)],["Calls right now",String(d.sessionCount||0)],["On the hold shelf",String(d.parkedCount||0)],["Free memory",d.freeHeap===undefined?"":fmtBytes(d.freeHeap)],["Largest free piece",d.largestFreeBlockInternal===undefined?"":fmtBytes(d.largestFreeBlockInternal)],["Last restart",d.resetReason]];
var key=JSON.stringify([rows,bad]);
if(key===conKey)return;
conKey=key;
var h=$("con-health");
h.textContent="";
if(bad.length)bad.forEach(t=>{h.append(dom("div",{class:"line"},dom("strong",{text:t})));});
else h.append(dom("p",{class:"big",text:"Everything looks good."}));
conRows("con-kv",rows.filter(r=>r[1]!==""&&r[1]!=null));
}
function conTraceLine(r){
return dom("p",{text:(r.dir==="out"?"To ":"From ")+mntText(r.peer)+" (#"+r.seq+(r.truncated?", cut short":"")+")\n"+String(r.text==null?"":r.text)});
}
function conRenderTrace(recs,on,err){
var box=$("con-trace"),end=box.scrollHeight-box.scrollTop-box.clientHeight<40;
$("con-trace-btn").textContent=on?"Stop watching":"Start watching";
setMsg("con-trace-state",on&&err?"Lost touch, trying again: "+err:"",err?"err":"");
box.hidden=!on;
var list=(recs||[]).slice(-CON_TRACE_MAX);
if(!on||!list.length||list[list.length-1].seq<conSeq){box.textContent="";conSeq=-1;}
if(!on)return;
if(!list.length){box.append(dom("p",{class:"hint",text:"Nothing yet. Make a call."}));return;}
if(conSeq<0)box.textContent="";
/* Only what is new is added, so the messages stay put while they are read. */
list.filter(r=>r.seq>conSeq).forEach(r=>{box.append(conTraceLine(r));conSeq=r.seq;});
while(box.children.length>CON_TRACE_MAX)box.firstChild.remove();
if(end)box.scrollTop=box.scrollHeight;
}
function conTraceToggle(){
if(sig.traceOn.peek())stopTrace();
else startTrace();
}
function mntLoadSyslog(){
return getJson("/api/syslog").then(d=>{
if(d.supported===false)$("mnt-sys-state").textContent="Not on this box.";
else $("mnt-sys-state").textContent=d.enabled?"On now.":"Off now.";
$("mnt-sys-host").value=d.host||"";
$("mnt-sys-port").value=d.port==null?"":String(d.port);
setMsg("mnt-sys-msg","");
}).catch(mntCatch("mnt-sys-msg","Could not read this"));
}
function mntSyslogSave(){
if(!needLogin("mnt-sys-msg"))return;
post("/api/syslog",{host:$("mnt-sys-host").value.trim(),port:$("mnt-sys-port").value.trim()}).then(d=>{
setMsg("mnt-sys-msg",d.message||"Saved.","ok");
return mntLoadSyslog();
}).catch(mntCatch("mnt-sys-msg","Not saved"));
}
function mntLoadCoredump(){
return getJson("/api/coredump/info").then(d=>{
conRows("mnt-core-kv",d.present?[["Crash report","There is one"],["Size",d.size==null?"":fmtBytes(d.size)],["Readable",d.valid?"Yes":"No"],["Task",d.task],["Program counter",d.pc],["Software build",d.elfSha],["Reason",d.reason]]:[["Crash report",d.supported?"None. Good.":"Not on this box"]]);
setMsg("mnt-core-msg","");
}).catch(mntCatch("mnt-core-msg","Could not read this"));
}
function mntCoreDownload(){
if(mntBlocked("mnt-core-msg",true))return;
mntDownload("/api/coredump","pocketdial-coredump.bin","mnt-core-msg");
}
/* Erasing cannot be undone: two presses. */
function mntCoreErase(){
if(!needLogin("mnt-core-msg"))return;
ui.arm($("mnt-core-erase"),"Erase the report",()=>{
post("/api/coredump/erase","").then(()=>{
setMsg("mnt-core-msg","Erased.","ok");
return mntLoadCoredump();
}).catch(mntCatch("mnt-core-msg","Not erased"));
});
}
function mntPcap(){
if(!needLogin("mnt-pcap-msg"))return;
mntDownload("/api/pcap","pocketdial-capture.pcap","mnt-pcap-msg");
}
[["sys-save",mntSyslogSave],["core-refresh",mntLoadCoredump],["core-dl",mntCoreDownload],["core-erase",mntCoreErase],["pcap-btn",mntPcap]].forEach(p=>{$("mnt-"+p[0]).addEventListener("click",p[1]);});
store.effect(()=>{sig.nav.get();conRender();});
store.effect(()=>{conRenderTrace(sig.trace.get(),sig.traceOn.get(),sig.traceErr.get());});
store.effect(()=>{
sig.admin.get();
if(sig.nav.get()!=="console"||!canWrite())return;
mntLoadSyslog();
mntLoadCoredump();
});
