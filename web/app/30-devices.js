/* 30-devices: who may join (Learn or Secure), the phones the box remembers, and desk-phone setup (SIP PnP and the
   zero-touch window). Passwords are set on each phone's own page (20-phone.js).
   Routes: GET and POST /api/registrar, POST /api/registrar/device, POST /api/registrar/forget-learned, GET and
   POST /api/pnp, GET and POST /api/zero-touch. */

function devParse(t){
  if(typeof t==="string"){try{return JSON.parse(t);}catch(e){return {};}}
  return t||{};
}


function devSet(id,v){
  var e=$(id);
  if(e)e.textContent=(v===undefined||v===null||v==="")?"\u2014":String(v);
}

function devCell(tr,v){
  var td=mk("td");
  td.textContent=(v===undefined||v===null||v==="")?"\u2014":String(v);
  tr.appendChild(td);
}

function devEmptyRow(body,cols,text){
  var tr=mk("tr");
  var td=mk("td");
  td.colSpan=cols;
  td.textContent=text;
  tr.appendChild(td);
  body.appendChild(tr);
}

/* Runs when Devices is shown and when the session changes. Nothing is fetched before a session exists. */
function devicesShown(){
  var ok=canWrite();
  $("reg-out").hidden=ok;
  $("reg-in").hidden=!ok;
  if(!ok)return;
  setMsg("reg-msg","","");
  devFetchRegistrar();
  devFetchPnp();
  devFetchZeroTouch();
}

/* ---- Registration (Learn) ---- */

function devFetchRegistrar(){
  if(!canWrite())return Promise.resolve();
  return httpMethod("GET","/api/registrar",null)
    .then(t=>{renderRegistrar(devParse(t));})
    .catch(e=>{setMsg("reg-msg","Could not read this ("+e.message+").",msgCls(e));});
}

function renderRegistrar(d){
  d=d||{};
  var mode=d.mode||"unknown";
  $("reg-mode-cur").textContent=(d.attached===false)?"the phone part isn’t running":mode==="learn"?"new phones welcome":mode==="secure"?"only with a password":mode;
  if(d.attached!==false&&mode!=="unknown"){document.querySelectorAll("[name=reg-mode]").forEach(r=>{r.checked=r.value===mode;});}
  var body=$("reg-roster-body");
  body.textContent="";
  var devs=d.devices||[];
  var learned=0;
  devs.forEach(x=>{if(x.state!=="secured")learned++;});
  $("reg-forget-all").setAttribute("aria-disabled",learned?"false":"true");
  if(!devs.length){
    devEmptyRow(body,4,(mode==="learn")
      ? "None yet. Connect a phone and it shows up here."
      : "None.");
    return;
  }
  devs.forEach(x=>{
    var tr=mk("tr");
    devCell(tr,nameOf(x.extension)+" ("+x.extension+")");
    devCell(tr,x.mac);
    var tdS=mk("td");
    var known=phoneIndex()[x.extension],sec=x.state==="secured"||!!(known&&known.password);
    tdS.textContent=(sec?"password":"no password")+(sec?"":x.shared?" \u00b7 shared":x.locked?" \u00b7 locked":" \u00b7 unlocked")+(x.online?" \u00b7 online":"");
    tr.appendChild(tdS);
    var tdA=mk("div"),tdW=mk("td");
    tdA.className="row-btns";
    tdW.appendChild(tdA);
    if(!sec){
      var b=mk("button");
      b.type="button";
      b.className="btn";
      b.textContent="Set a password";
      b.setAttribute("aria-label","Set a password for "+nameOf(x.extension));
      b.setAttribute("data-go","phone/"+encodeURIComponent(x.extension));
      tdA.appendChild(b);
    }
    var f=mk("button");
    f.type="button";
    f.className="btn";
    f.textContent="Forget";
    f.setAttribute("aria-label","Forget "+x.extension);
    f.onclick=()=>{devRegistrarAction("forget",x.mac,f);};
    tdA.appendChild(f);
    tr.appendChild(tdW);
    body.appendChild(tr);
  });
}

/* Secure turns away every phone without a password, so the names of those phones come first, then two presses. */
function devSaveMode(){
  if(!needLogin("reg-msg"))return;
  var pick=document.querySelector("[name=reg-mode]:checked"),mode=pick&&pick.value;
  if(!mode){setMsg("reg-msg","Pick one first.","");return;}
  const send=()=>{
    post("/api/registrar","mode="+encodeURIComponent(mode))
      .then(t=>{
        renderRegistrar(devParse(t));
        setMsg("reg-msg","Saved.","ok");
      })
      .catch(fm("reg-msg"));
  };
  if(mode!=="secure")return send();
  var bare=phoneList().filter(p=>!p.password&&!p.secured).map(phoneName);
  if(bare.length)setMsg("reg-msg",(bare.length===1?"This phone has no password and will stop working: ":"These phones have no password and will stop working: ")+bare.join(", ")+".","err");
  ui.arm($("reg-mode-save"),"Save",send);
}

/* Forget drops the record and the phone is re-adopted on its next registration: two presses. */
function devRegistrarAction(action,target,btn){
  if(!needLogin("reg-msg"))return;
  var send=()=>{
    post("/api/registrar/device","action="+encodeURIComponent(action)+"&target="+encodeURIComponent(target))
      .then(t=>{
        renderRegistrar(devParse(t));
        $("reg-known").focus();
        ui.toast("Forgotten.","ok");
      }).catch(fm("reg-msg"));
  };
  if(action==="forget")ui.arm(btn,"Forget",send);else send();
}

function devForgetLearned(){
  if(!needLogin("reg-msg"))return;
  if($("reg-forget-all").getAttribute("aria-disabled")==="true")return;
  ui.arm($("reg-forget-all"),"Forget all",()=>{
    post("/api/registrar/forget-learned","").then(t=>{
      renderRegistrar(devParse(t));
      $("reg-known").focus();
      ui.toast("All forgotten.","ok");
    }).catch(fm("reg-msg"));
  });
}

/* ---- SIP PnP ---- */

function devFetchPnp(){
  if(!canWrite())return Promise.resolve();
  return httpMethod("GET","/api/pnp",null)
    .then(t=>{devRenderPnp(devParse(t));})
    .catch(e=>{setMsg("pnp-msg","Could not read this ("+e.message+").",msgCls(e));});
}

function devRenderPnp(d){
  d=d||{};
  var on=d.attached!==false;
  var mode=d.mode||"unknown";
  devSet("pnp-mode-cur",on?mode:"The phone part isn’t running");
  if(on&&mode!=="unknown"){$("pnp-mode").value=mode;}
  devPnpLabel();
  devSet("pnp-listening",on?(d.listening?"yes":"no"):null);
  devSet("pnp-errno",on?(d.socketErrno||0):null);
  devSet("pnp-netmask",on?d.netmask:null);
  var rx=(on&&d.rx)||{};
  devSet("pnp-rx-dgram",on?rx.datagrams:null);
  devSet("pnp-rx-off",on?rx.offSubnet:null);
  devSet("pnp-rx-notpnp",on?rx.notPnp:null);
  devSet("pnp-rx-answered",on?rx.answered:null);
  var body=$("pnp-body");
  body.textContent="";
  var devs=(on&&d.devices)||[];
  if(!devs.length){
    devEmptyRow(body,8,"None seen yet.");
    return;
  }
  /* Vendor, model and version are text sent by the phone: textContent only. */
  devs.forEach(x=>{
    var tr=mk("tr");
    devCell(tr,x.mac);
    devCell(tr,x.vendor);
    devCell(tr,x.model);
    devCell(tr,x.version);
    devCell(tr,x.ip);
    devCell(tr,x.seen);
    devCell(tr,x.lastSeen);
    devCell(tr,x.notified?"yes":"no");
    body.appendChild(tr);
  });
}

/* Turning Provision on makes this board answer phones' provisioning requests (another PBX on the LAN may
   answer too), so that one change is two presses on Save; the other modes apply at once. */
function devSavePnp(){
  if(!needLogin("pnp-msg"))return;
  var mode=$("pnp-mode").value;
  var was=$("pnp-mode-cur").textContent;
  var send=()=>{
    post("/api/pnp","mode="+encodeURIComponent(mode))
      .then(t=>{
        devRenderPnp(devParse(t));
        setMsg("pnp-msg","Saved.","ok");
      }).catch(fm("pnp-msg"));
  };
  if(mode==="provision"&&was!=="provision")ui.arm($("pnp-apply"),"Start answering",send);else send();
}
function devPnpLabel(){
  var b=$("pnp-apply"),on=$("pnp-mode").value==="provision"&&$("pnp-mode-cur").textContent!=="provision";
  ui.disarm(b);
  b.textContent=on?"Start answering":"Save";
  b.className=on?"btn":"btn btn-primary";
}
$("pnp-mode").addEventListener("change",devPnpLabel);

/* ---- Zero-touch claim window ---- */

function devFetchZeroTouch(){
  if(!canWrite())return Promise.resolve();
  return httpMethod("GET","/api/zero-touch",null)
    .then(t=>{devRenderZeroTouch(devParse(t));})
    .catch(e=>{setMsg("zt-msg","Could not read this ("+e.message+").",msgCls(e));});
}

function devRenderZeroTouch(d){
  d=d||{};
  var on=d.attached!==false;
  var open=on&&!!d.open;
  setSt($("zt-state"),!on?"The phone part isn’t running":(open?"Open":"Closed"));
  devSet("zt-range",(open&&d.lo!==undefined)?(d.lo+" to "+d.hi):null);
  devSet("zt-secs",open?d.secondsLeft:null);
  devSet("zt-unclaimed",on?d.unclaimed:null);
  devSet("zt-free",on?d.free:null);
  devSet("zt-refusals",on?d.refusals:null);
  devSet("zt-lastref",on?d.lastRefusal:null);
  devSet("zt-learnonly",on?(d.learnOnly?"yes":"no"):null);
}

function devOpenZeroTouch(){
  if(!needLogin("zt-msg"))return;
  var lo=$("zt-lo").value.trim(),hi=$("zt-hi").value.trim(),min=$("zt-minutes").value.trim();
  if(!lo||!hi||!min){
    setMsg("zt-msg","Fill in all three.","");
    return;
  }
  post("/api/zero-touch","open=1&lo="+encodeURIComponent(lo)+"&hi="+encodeURIComponent(hi)+"&minutes="+encodeURIComponent(min))
    .then(t=>{
      devRenderZeroTouch(devParse(t));
      setMsg("zt-msg","Open.","ok");
    })
    .catch(fm("zt-msg"));
}

function devCloseZeroTouch(){
  if(!needLogin("zt-msg"))return;
  post("/api/zero-touch","open=0")
    .then(t=>{
      devRenderZeroTouch(devParse(t));
      setMsg("zt-msg","Closed.","ok");
    })
    .catch(fm("zt-msg"));
}

store.effect(()=>{
  sig.admin.get();
  if(sig.nav.get()==="devices")devicesShown();
});
