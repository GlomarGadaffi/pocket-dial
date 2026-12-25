/* 84-updates: firmware upload and restart, plus the helpers the pages after it share (mnt*).
   Routes: GET /api/ota/status (core), POST /api/ota/upload, POST /api/ota/reboot. */
function mntNeed(id,owner){
setMsg(id,adminState.needsSetup?"Choose a password first.":owner?"Only the owner can do this. Log in as the owner.":"Log in to change this.","");
}
function mntBlocked(id,owner){
var no=owner?!(canWrite()&&isOwner()):!canWrite();
if(no)mntNeed(id,owner);
return no;
}
function mntErr(e){
return e&&e.message?e.message:String(e);
}
function mntFail(id,what,e){
if(e&&e.cancelled)return;
setMsg(id,what+": "+mntErr(e),msgCls(e));
}
function mntCatch(id,what){
return e=>mntFail(id,what,e);
}
function mntText(v){
return v==null||v===""?"—":String(v);
}
function mntPick(id){
var el=$(id);
return el&&el.files&&el.files[0];
}
function mntSaveBlob(blob,name){
var url=URL.createObjectURL(blob),a=mk("a");
a.href=url;
a.download=name;
document.body.appendChild(a);
a.click();
a.remove();
setTimeout(()=>URL.revokeObjectURL(url),1000);
}
function mntDownload(path,name,msgId){
return fetch(path,{credentials:"same-origin"}).then(r=>{
if(r.status===401&&adminState.loggedIn)handleAuthExpired();
if(!r.ok)return r.text().then(t=>{throw new Error(parseJsonOr(t).error||STATUS_TXT[r.status]||("HTTP "+r.status));});
return r.blob().then(b=>{
mntSaveBlob(b,name);
setMsg(msgId,"Download started: "+name+" ("+fmtBytes(b.size)+").","ok");
});
}).catch(mntCatch(msgId,"Download failed"));
}
/* The state arrives from core's fetchOtaStatus through sig.ota. */
function mntRenderOta(d){
if(!d)return;
if(d.fetchError)return setMsg("mnt-ota-state","Could not read the update state: "+d.fetchError,"err");
$("mnt-ota-running").textContent=mntText(d.runningPartition);
$("mnt-ota-parts").textContent=mntText(d.boot)+" / "+mntText(d.next);
setSt($("mnt-ota-inprogress"),d.inProgress?"Updating now":d.pendingVerify?"On trial":"Nothing waiting",d.inProgress||d.pendingVerify?"p2":"");
setSt($("mnt-ota-supported"),d.otaSupported?"Yes":"No");
setSt($("mnt-ota-pending"),d.pendingVerify?"Yes, until it proves itself":"No",d.pendingVerify?"p2":"");
setMsg("mnt-ota-state","");
}
function mntOtaUpload(){
if(mntBlocked("mnt-ota-msg",true))return;
if(otaUploading)return;
var file=mntPick("mnt-ota-file");
if(!file)return setMsg("mnt-ota-msg","Pick a .bin file first.","");
if(file.size===0)return setMsg("mnt-ota-msg","That file is empty. Pick it again.","");
var row=$("mnt-ota-prog-row"),bar=$("mnt-ota-prog"),pct=$("mnt-ota-pct");
row.hidden=false;
bar.value=0;
pct.textContent="0";
otaUploading=true;
setMsg("mnt-ota-msg","Sending "+file.name+"…","");
uploadBody("/api/ota/upload",file,f=>{
var p=Math.round(f*100);
bar.value=p;
pct.textContent=String(p);
}).then(d=>{
bar.value=100;
pct.textContent="100";
setMsg("mnt-ota-msg","The box has it. Restart the box to start using it.","ok");
return fetchOtaStatus();
}).catch(e=>{
row.hidden=true;
setMsg("mnt-ota-msg",mntErr(e),"err");
}).then(()=>{otaUploading=false;});
}
/* A restart ends every call: two presses. */
function otaReboot(){
if(!needLogin("mnt-ota-msg"))return;
ui.arm($("mnt-ota-reboot-btn"),"Restart the box",()=>{
setMsg("mnt-ota-msg","Restarting…","");
post("/api/ota/reboot","confirm=1").then(d=>{
setMsg("mnt-ota-msg",d.message||"Restarting. This page comes back by itself.","ok");
}).catch(mntCatch("mnt-ota-msg","Could not restart"));
});
}
$("mnt-ota-upload-btn").addEventListener("click",mntOtaUpload);
$("mnt-ota-reboot-btn").addEventListener("click",otaReboot);
store.effect(()=>{mntRenderOta(sig.ota.get());});
store.effect(()=>{
var d=sig.status.get();
if(d)$("upd-version").textContent=mntText(d.version);
});
