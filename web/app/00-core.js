/* 00-core.js: helpers, auth, poll loop, nav, toasts, confirm. Sections call these and never redefine them.
   Requests reject with .status and .data; .cancelled means a 409 confirm was declined. Signals: read with .get() inside store.effect(fn).
   Gate controls with data-needs="login"|"owner". poll.register(path, ms, fn, "<section>") runs only while shown; true runs always. */
/* Swapped for the session token when served. */
var PD_CSRF="__PD_CSRF__";
/* The board serves 3 connections and refuses a source that holds more than 2 (kMaxConnectionsPerSource, #529),
   and a 3rd request is DRAM it cannot spare. The page used to fire up to 6 GETs at once at boot and got 503s. Every
   fetch goes through a FIFO queue of 2, and a slot frees when the body has been read, not at the headers. Uploads
   use XHR and are not queued. */
(function(){var f=window.fetch.bind(window),q=[],n=0;
 function done(){n--;next();}
 function next(){while(n<2&&q.length){var j=q.shift();n++;
  f(j.u,j.o).then(r=>{r.clone().arrayBuffer().then(done,done);j.res(r);},e=>{done();j.rej(e);});}}
 window.fetch=function(u,o){return new Promise((res,rej)=>{q.push({u:u,o:o,res:res,rej:rej});next();});};
})();
var adminState={needsSetup:false,loggedIn:false,role:"",csrf:PD_CSRF,ownerProvisioned:false,remain:0,expired:false};
var otaUploading=false;
var failCount=0;
var lastAdminKey="";
var reloadAsked=false;
var gateQueued=false;
/* Sections present in the DOM at start, in document order. A build profile may leave some out; every link to a
   missing section goes with it. A missing section is never an error. */
var SECS=[].map.call(document.querySelectorAll("section[id^='sec-']"),s=>s.id.slice(4));
document.querySelectorAll("[data-sec]").forEach(n=>{if(SECS.indexOf(n.getAttribute("data-sec"))<0)n.remove();});
var STATUS_TXT={411:"Length required: the upload had no size",413:"File too large",422:"File rejected: wrong format or content",429:"Too many attempts. Locked out; wait a minute and try again.",501:"Not supported on this build"};
function mk(t){
 return document.createElement(t);
}
function $(id){
 return document.getElementById(id);
}
function rj(r){
 if(!r.ok)throw new Error("HTTP "+r.status);
 return r.json();
}
function esc(s){
 return String(s==null?"":s).replace(/&/g,"&amp;").replace(/</g,"&lt;").replace(/>/g,"&gt;").replace(/"/g,"&quot;").replace(/'/g,"&#39;");
}
function parseJsonOr(t){
 try{return JSON.parse(t);}catch(e){return {};}
}
function formBody(o){
 return Object.keys(o).filter(k=>o[k]!=null).map(k=>encodeURIComponent(k)+"="+encodeURIComponent(o[k])).join("&");
}
function pad2(n){
 return (n<10?"0":"")+n;
}
function fmtClock(sec){
 sec=Math.max(0,Math.floor(sec||0));
 var h=Math.floor(sec/3600),m=Math.floor(sec%3600/60),s=sec%60;
 return (h>0?h+":"+pad2(m):m)+":"+pad2(s);
}
/* "3 days", "2 hours", "5 minutes": the largest unit only. */
function fmtUptime(sec){
 var n=[[86400,"day"],[3600,"hour"],[60,"minute"]].find(u=>sec>=u[0]);
 if(!n)return "less than a minute";
 var v=Math.floor(sec/n[0]);
 return v+" "+n[1]+(v===1?"":"s");
}
function fmtBytes(n){
 n=Number(n)||0;
 if(n<1024)return n+" B";
 if(n<1048576)return (n/1024).toFixed(1)+" KiB";
 return (n/1048576).toFixed(1)+" MiB";
}
/* Mirrors the server: a Sysop also passes owner gates until an owner exists. */
function canWrite(){
 return adminState.loggedIn&&!adminState.needsSetup;
}
function isOwner(){
 return adminState.role==="owner"||(adminState.role==="sysop"&&!adminState.ownerProvisioned);
}
/* ---- signal store ---- */
var store=(()=>{
 var cur=null;
 const drop=e=>{e.deps.forEach(s=>s.off(e));e.deps=[];};
 const run=e=>{
  if(e.dead||e.busy)return;
  drop(e);
  var prev=cur;
  cur=e;
  e.busy=true;
  try{e.fn();}catch(x){if(window.console)console.error(x);}
  e.busy=false;
  cur=prev;};
 const signal=v=>{
  var subs=[];
  var s={
   get:()=>{if(cur&&subs.indexOf(cur)<0){subs.push(cur);cur.deps.push(s);}return v;},
   peek:()=>v,
   set:n=>{if(n===v)return;v=n;subs.slice().forEach(run);},
   off:e=>{var i=subs.indexOf(e);if(i>=0)subs.splice(i,1);}};
  return s;};
 const effect=fn=>{
  var e={fn:fn,deps:[],dead:false,busy:false};
  run(e);
  return ()=>{e.dead=true;drop(e);};};
 return {signal:signal,effect:effect};
})();
var CDR_OUT={auth:false,msg:"Log in to view the call log",recs:[]};
var sig={
 status:store.signal(null),
 book:store.signal([]),
 online:store.signal(true),
 cdr:store.signal(CDR_OUT),
 admin:store.signal({loggedIn:false,needsSetup:false,role:"",ownerProvisioned:false}),
 ota:store.signal(null),
 moh:store.signal(null),
 trace:store.signal([]),
 traceOn:store.signal(false),
 traceErr:store.signal(""),
 nav:store.signal("")};
/* ---- messages: inline (setMsg), toast, confirm ---- */
/* Writes only a real change: a live region written again with the same words can be read out again. */
function setText(e,t){
 if(e.textContent!==t)e.textContent=t;
}
/* Reads a sentence out to a screen reader without showing it. */
function say(t){
 $("say").textContent=t;
}
/* Solid fill is for device faults (5xx, or no HTTP status at all). A 4xx is a refusal or bad input: grey. */
function msgCls(e){return e&&e.status>=400&&e.status<500?"":"err";}
function fm(id,pre){
 return e=>{setMsg(id,(pre===undefined?"Error: ":pre)+e.message,msgCls(e));};
}
function setMsg(id,txt,cls){
 var e=$(id);
 if(!e)return;
 e.setAttribute("role",cls==="err"?"alert":"status");
 setText(e,txt||"");
 e.className="msg"+(cls?" "+cls:"");
}
/* A short state word. cls: p1 broken, p2 needs a look, live a call. */
function setSt(el,txt,cls){if(!el)return;el.className="st"+(cls?" "+cls:"");el.textContent=txt.replace(/^[▲◆■·] /,"");}
var ui={};
/* kind "err" is for a fault; anything else is a plain note. */
ui.toast=(text,kind)=>{
 var err=kind==="err",host=$(err?"toast-alert":"toast-status"),p=mk("button");
 p.type="button";
 p.className="toast"+(err?" err":"");
 p.textContent=text;
 p.title="Close";
 const gone=()=>p.remove();
 p.addEventListener("click",gone);
 host.appendChild(p);
 while(host.children.length>3)host.firstChild.remove();
 /* It stays while it is pointed at or has the keyboard. */
 const later=()=>{if(p.matches(":hover,:focus"))setTimeout(later,2000);else gone();};
 setTimeout(later,err?15000:6000);};
function showDlg(d){
 if(d.open)return;
 if(d.showModal)d.showModal();else d.setAttribute("open","");
}
/* Something that cannot be undone takes two presses of the same button: the first turns it red and asks, the
   second does it. It goes back by itself after 20 s. One button asks at a time. A held key or a double click
   counts as one press. */
var armCur=null;
function armPaint(b,on){
 if(on){b._t=b.textContent;b._a=b.getAttribute("aria-label");}
 b.classList.toggle("armed",on);
 b.textContent=on?"Sure? Press again":b._t;
 if(on)b.setAttribute("aria-label","Sure? Press again: "+b._armLabel);
 else if(b._a)b.setAttribute("aria-label",b._a);
 else b.removeAttribute("aria-label");
}
ui.disarm=b=>{
 if(!b||!b._armT)return;
 clearTimeout(b._armT);
 b._armT=0;
 if(b===armCur)armCur=null;
 armPaint(b,false);};
ui.arm=(b,label,onExec)=>{
 if(!b)return;
 if(b._armT){
  if(Date.now()-b._armAt<500)return;
  ui.disarm(b);
  onExec();
  return;}
 b._armLabel=label;
 ui.disarm(armCur);
 armCur=b;
 armPaint(b,true);
 b._armAt=Date.now();
 say("Press again to confirm: "+label);
 b._armT=setTimeout(()=>{ui.disarm(b);say("Cancelled. Nothing changed.");},20000);};
document.addEventListener("keydown",e=>{if(e.repeat&&e.key==="Enter"&&e.target.closest("button"))e.preventDefault();},true);
/* The dialog asks a question the server raised (409 confirm=LOCKOUT) or a reload; destructive actions never use it. */
var confirmRes=null;
ui.confirm=(title,line,actionLabel)=>{
 var d=$("confirm-dlg");
 if(confirmRes){var old=confirmRes;confirmRes=null;old(false);}
 $("confirm-t").textContent=title;
 $("confirm-d").textContent=line;
 $("confirm-yes").textContent=actionLabel||"Confirm";
 return new Promise(res=>{
  confirmRes=res;
  showDlg(d);
  $("confirm-no").focus();});};
/* The buttons resolve the promise themselves; Esc still lands on close. */
function confirmEnd(ok){
 var r=confirmRes,d=$("confirm-dlg");
 confirmRes=null;
 if(d.open)d.close();
 if(r)r(ok);
}
$("confirm-yes").addEventListener("click",e=>{e.preventDefault();confirmEnd(true);});
$("confirm-no").addEventListener("click",e=>{e.preventDefault();confirmEnd(false);});
$("confirm-dlg").addEventListener("close",()=>{confirmEnd(false);});
/* Turning on an anchor media path defaults to NO. ui.accept() resolves true only when the admin ticks the box
   and presses "Accept and enable"; Esc, click-away and "No" resolve false. Nothing is remembered: each enable asks. */
var acceptRes=null;
ui.accept=()=>{
 var d=$("accept-dlg");
 if(acceptRes){var old=acceptRes;acceptRes=null;old(false);}
 $("accept-ck").checked=false;
 $("accept-yes").disabled=true;
 return new Promise(res=>{
  acceptRes=res;
  showDlg(d);
  $("accept-no").focus();});};
function acceptEnd(ok){
 var r=acceptRes,d=$("accept-dlg");
 acceptRes=null;
 if(d.open)d.close();
 if(r)r(ok);
}
$("accept-ck").addEventListener("change",()=>{$("accept-yes").disabled=!$("accept-ck").checked;});
$("accept-yes").addEventListener("click",e=>{e.preventDefault();if($("accept-ck").checked)acceptEnd(true);});
$("accept-no").addEventListener("click",e=>{e.preventDefault();acceptEnd(false);});
$("accept-dlg").addEventListener("close",()=>{acceptEnd(false);});
/* ---- gating: data-needs="login" | "owner" ---- */
function gateAllowed(need){
 if(need==="login")return canWrite();
 if(need==="owner")return canWrite()&&isOwner();
 return true;
}
function gateReason(need){
 if(adminState.needsSetup)return "Choose a password first.";
 if(need==="owner"&&adminState.loggedIn)return "Only the owner login can do this.";
 return "Log in to change this.";
}
ui.gate=root=>{
 (root||document).querySelectorAll("[data-needs]").forEach(n=>{
  var need=n.getAttribute("data-needs");
  if(!gateAllowed(need)){
   if(!n.hasAttribute("data-gated"))n._t0=n.getAttribute("title")||"";
   n.setAttribute("data-gated","1");
   n.setAttribute("aria-disabled","true");
   n.setAttribute("title",gateReason(need));
   return;}
  if(!n.hasAttribute("data-gated"))return;
  n.removeAttribute("aria-disabled");
  n.removeAttribute("data-gated");
  if(n._t0)n.setAttribute("title",n._t0);else n.removeAttribute("title");});};
function queueGate(){
 if(gateQueued)return;
 gateQueued=true;
 requestAnimationFrame(()=>{gateQueued=false;ui.gate(document);});
}
function gateDenied(n){
 var need=n.getAttribute("data-needs");
 if(need&&!gateAllowed(need)){
  if(!adminState.loggedIn&&!adminState.needsSetup){openLogin("Log in to change this.");return;}
  ui.toast(gateReason(need),"");
  return;}
 ui.toast(n.getAttribute("title")||"Not available right now.","");
}
document.addEventListener("click",e=>{
 var n=e.target&&e.target.closest?e.target.closest("[data-needs],[aria-disabled=true]"):null;
 if(!n)return;
 var need=n.getAttribute("data-needs");
 if(n.getAttribute("aria-disabled")!=="true"&&!(need&&!gateAllowed(need)))return;
 e.preventDefault();
 e.stopPropagation();
 gateDenied(n);},true);
/* ---- networking ---- */
var NO_ANSWER="The box didn’t answer. Try again in a moment.";
/* up={blob,onprog} sends an XHR upload with progress; both paths resolve to {ok,status,text()}. */
function wire(method,path,bs,up){
 if(up)return new Promise((res,rej)=>{
  var x=new XMLHttpRequest();
  x.open("POST",path,true);
  x.withCredentials=true;
  x.setRequestHeader("Content-Type","application/octet-stream");
  x.setRequestHeader("X-CSRF",PD_CSRF);
  if(up.onprog)x.upload.onprogress=v=>{if(v.lengthComputable)up.onprog(v.loaded/v.total);};
  x.onload=()=>res({ok:x.status>=200&&x.status<300,status:x.status,text:()=>Promise.resolve(x.responseText)});
  x.onerror=()=>{rej(new Error("Upload failed: network error"));};
  x.send(up.blob);});
 var o={method:method,credentials:"same-origin",headers:{}};
 if(method!=="GET"){
  o.headers["X-CSRF"]=PD_CSRF;
  if(bs){
   o.headers["Content-Type"]="application/x-www-form-urlencoded";
   o.body=bs;}}
 return fetch(path,o).catch(()=>{throw new Error(NO_ANSWER);});
}
/* Resolves with the parsed body ({} when empty). 401 ends the session, 403 asks for a reload,
   a 409 from POST /api/registrar asks to confirm LOCKOUT and resends, anything else is the server's message. */
function httpMethod(method,path,body,quiet,up){
 var bs=typeof body==="string"?body:(body?formBody(body):"");
 return wire(method,path,bs,up).then(r=>r.text().then(t=>{
  var d=parseJsonOr(t);
  if(r.ok)return d;
  var st=r.status,msg=d.error||d.message||STATUS_TXT[st]||("HTTP "+st);
  var e=new Error(msg);
  e.status=r.status;
  e.data=d;
  if(st===401){
   if(adminState.loggedIn){e.message="You were logged out. Log in again.";handleAuthExpired();}
   else{e.message="Log in to continue.";if(!quiet)openLogin("Log in to continue.");}
  }else if(st===403){
   if(d.error==="setup_required"){e.message="Choose a password first.";fetchAdminStatus();}
   else if(/owner/i.test(d.error||""))e.message="Only the owner login can do this.";
   else{e.message="This page is out of date. Reload it and try again.";reloadPrompt();}
  }else if(st===409&&path==="/api/registrar"&&method==="POST"&&!/(^|&)confirm=/.test(bs)){
   return ui.confirm("Are you sure?",msg,"Do it anyway").then(ok=>{
    if(!ok){e.cancelled=true;throw e;}
    return httpMethod(method,path,(bs?bs+"&":"")+"confirm=LOCKOUT",quiet);});}
  return Promise.reject(e);}));
}
function post(path,body){
 return httpMethod("POST",path,body);
}
function put(path,body){
 return httpMethod("PUT",path,body);
}
function del(path,body){
 return httpMethod("DELETE",path,body);
}
function getJson(path){
 return httpMethod("GET",path,null,true);
}
/* Raw-body upload (OTA image, MOH WAV). onprog gets a 0..1 fraction. */
function uploadBody(path,blob,onprog){
 return httpMethod("POST",path,"",true,{blob:blob,onprog:onprog});
}
function reloadPrompt(){
 if(reloadAsked)return;
 reloadAsked=true;
 ui.confirm("Reload this page?","The page is out of date, so the box did not accept that. Anything you typed and did not save will be lost.","Reload").then(ok=>{
  reloadAsked=false;
  if(ok)location.reload();});
}
/* ---- poll registry: core's own polls are the setInterval lines at the bottom ---- */
var poll={list:[],pub:["/api/status","/api/admin/status","/api/ota/status","/api/wifi/scan"]};
poll.want=e=>{
 var shown=e.always===true||e.always===nav.current;
 var pub=poll.pub.indexOf(e.path)>=0;
 return shown&&(pub||canWrite());};
poll.run=e=>{
 if(e.busy||document.hidden)return;
 e.busy=true;
 getJson(e.path).then(d=>{e.fn(d,null);},x=>{e.fn(null,x);}).then(()=>{e.busy=false;},()=>{e.busy=false;});};
poll.sync=()=>{
 poll.list.forEach(e=>{
  var w=poll.want(e);
  if(w&&!e.t){poll.run(e);e.t=setInterval(()=>poll.run(e),e.ms);}
  else if(!w&&e.t){clearInterval(e.t);e.t=0;}});};
poll.register=(path,ms,fn,always)=>{
 var e={path:path,ms:ms,fn:fn,always:always,t:0,busy:false};
 poll.list.push(e);
 poll.sync();
 return e;};
/* ---- fetchers owned by core; sections subscribe to the signals ---- */
function setOnline(ok){
 if(ok&&!sig.online.peek())document.querySelectorAll(".msg").forEach(e=>{if(e.textContent.indexOf(NO_ANSWER)>=0)e.textContent="";});
 var back=ok&&!sig.online.peek();
 /* The setup warning says no call works, 911 included: it stays up while the box is away. */
 if(!ok&&!adminState.needsSetup)setupBanner("");
 sig.online.set(ok);
 if(back)fetchAdminStatus();
 $("offline").hidden=ok;
}
function fetchStatus(){
 if(document.hidden)return Promise.resolve();
 return fetch("/api/status",{credentials:"same-origin"}).then(rj).then(d=>{
  failCount=0;
  setOnline(true);
  applyE911(d);
  applyEmergencyRoute(d);
  if(typeof renderBoard==="function"){try{renderBoard(d);}catch(x){if(window.console)console.error(x);}}
  sig.status.set(d);
 }).catch(()=>{
  failCount++;
  if(failCount>=2)setOnline(false);});
}
/* #521: emergencyRoute "none" keeps the route banner up; an absent field says nothing. */
function applyEmergencyRoute(d){
 var b=$("e911-route-banner");
 if(!b||!d||typeof d.emergencyRoute==="undefined")return;
 b.style.display=d.emergencyRoute==="none"?"":"none";
}
/* #450: an absent field shows nothing; hidden while emergencyRoute is "none" (the route banner covers it).
   No emergencyRoute at all means the SIP engine is not running: say so, except during setup, where the
   setup banner does. */
var offReads=0,downReads=0;
/* #1180: why the 3CX link is down, for the banner and Settings. */
function linkDownText(d){
 return d.anchorLoginRefused?"3CX refused the box’s login, so outside calls may not work, including 911. Check the 3CX login in Settings.":"The box has lost its link to 3CX, so outside calls may not work, including 911. It keeps trying by itself. If this stays, check the internet connection.";
}
function applyE911(d){var b=$("e911-banner");if(!b||!d||typeof d.e911Configured==="undefined")return;b.style.display=(d.e911Configured||d.emergencyRoute==="none")?"none":"";
 /* #792: anchor route names 3CX; other routes restore the default sentence. */
 var t=$("e911-banner-text");
 if(!t)return;
 if(t._def===undefined)t._def=t.textContent;
 /* Two reads in a row, and only once it is known that setup is done: at start-up this is true for a moment. */
 var off=d.emergencyRoute===undefined;
 offReads=off?offReads+1:0;
 /* #1180: the 3CX link takes a few seconds to come up after a restart. */
 downReads=d.anchorConnected===false?downReads+1:0;
 var down=downReads>4;
 b.querySelector("a").hidden=off||down;
 b.setAttribute("role",off||down?"alert":"status");
 if(off){
  b.style.display=adminState.needsSetup||!adminState.known||offReads<2?"none":"";
  setText(t,"The phone engine is not running. No call works, including 911. If this stays for more than a minute, restart the box from Settings, Updates.");
  return;
 }
 if(downReads){
  b.style.display=down?"":"none";
  if(down)setText(t,linkDownText(d));
  return;
 }
 setText(t,d.emergencyRoute==="anchor"?"A 911 call goes out through the 3CX anchor, whose own E911 setup applies. Nobody here is told when someone dials it.":t._def);
}
/* #167: wifiCapable is read from sig.status (82-wireless.js, 27-settings.js). Absent means capable. */
function fetchCdr(){
 if(document.hidden)return Promise.resolve();
 if(!canWrite()){sig.cdr.set(CDR_OUT);return Promise.resolve();}
 return fetch("/api/cdr",{credentials:"same-origin"}).then(r=>{
  if(r.status===401){
   if(adminState.loggedIn)handleAuthExpired();
   sig.cdr.set({auth:false,msg:"Log in to view the call log",recs:[]});
   return null;}
  return rj(r);
 }).then(recs=>{
  if(recs)sig.cdr.set({auth:true,msg:"",recs:recs});
 }).catch(e=>{
  sig.cdr.set({auth:true,msg:"Call log unavailable: "+e.message,recs:sig.cdr.peek().recs});});
}
function fetchOtaStatus(){
 if(document.hidden)return Promise.resolve();
 return fetch("/api/ota/status",{credentials:"same-origin"}).then(rj).then(d=>sig.ota.set(d)).catch(e=>sig.ota.set({fetchError:e.message}));
}
function fetchMohStatus(){
 if(document.hidden||!adminState.loggedIn||adminState.needsSetup)return Promise.resolve();
 return fetch("/api/moh",{credentials:"same-origin"}).then(r=>{
  if(r.status===401){handleAuthExpired();throw new Error("session expired");}
  return rj(r);
 }).then(d=>sig.moh.set(d)).catch(e=>sig.moh.set({fetchError:e.message}));
}
/* Trace polls only while on; startTrace/stopTrace are the only switches. */
var traceCtl={timer:0};
function startTrace(){
 if(sig.traceOn.peek())return;
 if(!adminState.loggedIn){ui.toast("Log in to start the trace.","");return;}
 sig.traceOn.set(true);
 pollTrace();
 traceCtl.timer=setInterval(pollTrace,1500);
}
function stopTrace(){
 if(traceCtl.timer){clearInterval(traceCtl.timer);traceCtl.timer=0;}
 sig.traceOn.set(false);
}
function pollTrace(){
 if(document.hidden)return Promise.resolve();
 return fetch("/api/trace",{credentials:"same-origin"}).then(r=>{
  if(r.status===401){handleAuthExpired();stopTrace();throw new Error("session expired");}
  return rj(r);
 }).then(recs=>{
  sig.traceErr.set("");
  sig.trace.set(recs||[]);
 }).catch(e=>{sig.traceErr.set(e.message);});
}
/* The names, colors and passwords-on flags the box keeps. Read at login and again after each change. */
function fetchPhones(){
 if(!canWrite()){sig.book.set([]);return Promise.resolve();}
 return getJson("/api/phones").then(d=>{sig.book.set(d.phones||[]);}).catch(e=>{if(e.message!==NO_ANSWER)ui.toast("Could not read your phones: "+e.message,"err");});
}
/* ---- admin session ---- */
function setupBanner(txt){
 var b=$("setup-banner");
 if(!b)return;
 setText(b,txt);
 b.style.display=txt?"":"none";
}
function fetchAdminStatus(){
 return fetch("/api/admin/status",{credentials:"same-origin"}).then(rj).then(d=>{
  adminState.known=true;
  adminState.needsSetup=!!d.needsSetup;
  adminState.loggedIn=!!d.authenticated;
  adminState.role=d.authenticated?(d.role||"sysop"):"";
  adminState.ownerProvisioned=!!d.ownerProvisioned;
  adminState.remain=d.sessionRemainingSec||0;
  if(adminState.loggedIn)adminState.expired=false;
  adminChanged();
  setupBanner(adminState.needsSetup?"Phones can’t connect until you choose a password. No call works until then, including 911.":"");
 }).catch(e=>{if(sig.online.peek()&&!(e instanceof TypeError))setupBanner("Could not read admin status: "+e.message);});
}
function renderAdminBar(){
 var a=adminState;
 $("auth-btn").textContent=a.loggedIn?"Log out":"Log in";
 $("auth-btn").hidden=a.needsSetup&&!a.loggedIn;
}
function adminChanged(){
 var a=adminState;
 var key=[a.loggedIn,a.needsSetup,a.role,a.ownerProvisioned].join("|");
 renderAdminBar();
 nav.render();
 ui.gate(document);
 if(key===lastAdminKey)return;
 lastAdminKey=key;
 sig.admin.set({loggedIn:a.loggedIn,needsSetup:a.needsSetup,role:a.role,ownerProvisioned:a.ownerProvisioned});
 poll.sync();
 if(!a.loggedIn)stopTrace();
 fetchStatus();
 fetchCdr();
 fetchPhones();
}
function handleAuthExpired(){
 if(!adminState.loggedIn)return;
 adminState.loggedIn=false;
 adminState.expired=true;
 adminState.role="";
 adminState.remain=0;
 adminChanged();
 openLogin("You were logged out. Log in again to carry on.");
}
function openLogin(note){
 if(adminState.needsSetup)return;
 var d=$("login-dlg");
 setMsg("login-msg",note||"","");
 showDlg(d);
 if($("login-user").value!=="admin")$("login-more").open=true;
 $("login-pass").focus();
}
function adminLogin(userId,passId,msgId){
 var user=$(userId).value,pass=$(passId).value;
 if(!user||!pass){setMsg(msgId,"Enter your password.","");return Promise.resolve(false);}
 $(passId).value="";
 return adminSignIn(user,pass,msgId,"That password isn’t right.");
}
function adminSignIn(user,pass,msgId,refused){
 return fetch("/api/admin/login",{method:"POST",credentials:"same-origin",headers:{"Content-Type":"application/x-www-form-urlencoded"},body:formBody({username:user,password:pass})}).then(r=>{
  return r.text().then(t=>{
   var d=parseJsonOr(t);
   if(r.status===401){setMsg(msgId,refused,"");return false;}
   if(r.status===429){setMsg(msgId,d.error||STATUS_TXT[429],"");return false;}
   if(!r.ok){setMsg(msgId,"Login failed (HTTP "+r.status+").","");return false;}
   if(d.csrf){PD_CSRF=d.csrf;adminState.csrf=d.csrf;}
   adminState.loggedIn=true;
   adminState.expired=false;
   adminState.needsSetup=!!d.needsSetup;
   adminState.role=d.role||"sysop";
   setMsg(msgId,"","");
   adminChanged();
   fetchAdminStatus();
   return true;});
 }).catch(e=>{
  setMsg(msgId,e instanceof TypeError?NO_ANSWER:"Login failed: "+e.message,"");
  return false;});
}
function adminLogout(){
 return fetch("/api/admin/logout",{method:"POST",credentials:"same-origin"}).then(r=>{
  if(!r.ok)throw new Error("HTTP "+r.status);
  PD_CSRF="";
  adminState.csrf="";
  adminState.loggedIn=false;
  adminState.expired=false;
  adminState.role="";
  adminState.remain=0;
  stopTrace();
  adminChanged();
   return fetchAdminStatus();
 }).catch(e=>{ui.toast("Log out failed: "+e.message,"err");});
}
/* The board accepts only set-credential until the factory login is replaced, and that call needs a
   session, so this signs in with the published factory login first. */
function adminCompleteSetup(){
 var user=$("setup-user").value.trim(),pass=$("setup-pass").value,pin=$("setup-pin").value.trim();
 if(pass.length<8){setMsg("setup-msg","Use 8 or more characters.","");$("setup-pass").focus();return;}
 if(!user){setMsg("setup-msg","The username can’t be empty.","");return;}
 if(pin&&!/^[0-9]{4,16}$/.test(pin)){setMsg("setup-msg","The keypad PIN must be 4 to 16 digits.","");return;}
 if(/^(11|60|69|72|73|80)/.test(pin)){setMsg("setup-msg","The keypad PIN must not start with 11, 60, 69, 72, 73 or 80.","");return;}
 var b={username:user,password:pass},save=$("setup-save"),saved=false;
 if(pin)b.dtmfPin=pin;
 save.disabled=true;
 setMsg("setup-msg","Saving…","");
 (adminState.loggedIn?Promise.resolve(true):adminSignIn("admin","admin","setup-msg","This box may already have a password. Reload this page and log in.")).then(ok=>{
  if(!ok)return null;
  return post("/api/admin/set-credential",b).then(()=>{saved=true;return fetchAdminStatus();}).then(()=>{
   if(adminState.needsSetup)throw new Error("this page could not check it. Reload the page and log in with it.");
   $("setup-pass").value=$("setup-pin").value="";
   $("login-user").value=user;
   setMsg("setup-msg","","");
   nav.show("add",true);
   return adminState.loggedIn||adminSignIn(user,pass,"login-msg","Log in with your new password.");
  }).then(on=>{if(!on)openLogin("Your password is saved. Log in with it to carry on.");});
 }).catch(e=>{
  setMsg("setup-msg",(saved?"Your password was saved, but ":"Could not save your password: ")+e.message,msgCls(e));
  /* The login can be saved and the PIN refused. The form is then gone, so say it in a toast too. */
  return saved?null:fetchAdminStatus().then(()=>{if(!adminState.needsSetup)ui.toast("Your password was changed, but: "+e.message,"err");});
 }).then(()=>{save.disabled=false;});
}
/* ---- navigation ---- */
/* #phone/1001 shows section "phone" with nav.arg "1001". A section can name the menu entry it belongs to with
   data-under. The setup steps take the whole screen, without the menu. */
var nav={current:"",arg:""};
nav.render=()=>{
 var setup=adminState.needsSetup,out=!setup&&adminState.known&&!adminState.loggedIn&&/^(add|phone)$/.test(nav.current),sec=$("sec-"+nav.current),under=sec&&sec.getAttribute("data-under")||nav.current;
 document.body.classList.toggle("wiz",setup||(nav.current==="add"&&!out));
 $("need-login").hidden=!out;
 $("view-setup").hidden=!setup;
 SECS.forEach(name=>{$("sec-"+name).hidden=setup||out||name!==nav.current;});
 document.querySelectorAll("#nav [data-sec]").forEach(a=>{
  if(a.getAttribute("data-sec")===under)a.setAttribute("aria-current","page");
  else a.removeAttribute("aria-current");});};
nav.show=(name,focus,replace)=>{
 var at=String(name).split("/"),arg=at.slice(1).join("/");
 try{arg=decodeURIComponent(arg);}catch(e){arg="";}
 name=SECS.indexOf(at[0])<0?SECS[0]:at[0];
 var key=name+(arg?"/"+encodeURIComponent(arg):""),changed=nav.key!==key;
 nav.current=name;
 nav.arg=arg;
 nav.key=key;
 nav.render();
 if(location.hash!=="#"+key){
  if(replace)history.replaceState(null,"","#"+key);
  else location.hash=key;}
 var sec=$("sec-"+name),h=sec.querySelector("h1");
 document.title=(h&&h.textContent||name)+" - Pocket-Dial";
 if(changed){ui.disarm(armCur);sig.nav.set(key);poll.sync();scrollTo(0,0);}
 if(focus&&!adminState.needsSetup)sec.focus({preventScroll:true});};
function hashSection(){
 var h=location.hash.slice(1);
 return SECS.indexOf(h.split("/")[0])>=0?h:"";
}
window.addEventListener("hashchange",()=>{
 var h=hashSection();
 if(h)nav.show(h,true);});
/* ---- init ---- */
/* Fragments omit type and spellcheck; set them here. */
document.querySelectorAll("#main button:not([type])").forEach(b=>{b.type="button";});
document.querySelectorAll("#main input[type=text]").forEach(i=>{i.spellcheck=false;});
/* Live regions exist before their text changes. */
document.querySelectorAll(".msg[id]").forEach(function(e){e.setAttribute("role","status");});
$("auth-btn").addEventListener("click",()=>{
 if(adminState.loggedIn)adminLogout();else openLogin("");});
$("login-form").addEventListener("submit",e=>{
 e.preventDefault();
 adminLogin("login-user","login-pass","login-msg").then(ok=>{if(ok)$("login-dlg").close();});});
$("login-cancel").addEventListener("click",()=>{$("login-dlg").close();});
$("setup-form").addEventListener("submit",e=>{
 e.preventDefault();
 adminCompleteSetup();});
if(window.MutationObserver)new MutationObserver(queueGate).observe($("main"),{childList:true,subtree:true});
document.addEventListener("visibilitychange",()=>{
 if(!document.hidden){fetchStatus();fetchAdminStatus();fetchCdr();fetchOtaStatus();}});
store.effect(()=>{
 var n=sig.nav.get();
 if(n==="audio")fetchMohStatus();
 if(n!=="console"&&sig.traceOn.peek())stopTrace();});
document.addEventListener("click",e=>{
 var b=e.target.closest("[data-go]");
 if(b)nav.show(b.getAttribute("data-go"),true);});
nav.show(hashSection()||"phones",false,true);
renderAdminBar();
fetchStatus();fetchAdminStatus();fetchOtaStatus();
setInterval(fetchStatus,2000);
setInterval(fetchCdr,5000);
setInterval(fetchAdminStatus,15000);
setInterval(()=>{if(!otaUploading)fetchOtaStatus();},15000);
setInterval(()=>{if(nav.current==="audio")fetchMohStatus();},3000);
setInterval(()=>{
  if(adminState.loggedIn&&adminState.remain>0){
    adminState.remain--;
    if(adminState.remain===0)fetchAdminStatus();
  }
},1000);
/* Boot marker (brief 8 step 5): reached only if the whole script block parsed and core's init ran. */
document.documentElement.setAttribute("data-booted","1");
