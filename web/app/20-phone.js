/* 20-phone: everything about one phone, at #phone/<extension>.
   Routes: POST /api/dnd, /api/voicemail, /api/forward, /api/kill, /api/phones, /api/phones/password,
   /api/phones/outside, /api/phones/ring, /api/phones/remove. State comes from phoneIndex(). */
var one={ext:"",edit:false,busy:{},key:"",asking:"",ringing:false};

function oneBody(more){
  return Object.assign({extension:one.ext},more);
}
/* Sends one change, holds that control still until the next status read shows it, and says so if it is refused. */
function oneSend(id,path,body,done){
  var ext=one.ext;
  one.busy[id]=true;
  setMsg("one-msg","","");
  return post(path,oneBody(body)).then(()=>{if(done)ui.toast(done,"ok");},e=>{if(one.ext===ext)setMsg("one-msg","Not saved: "+e.message,msgCls(e));})
    .then(()=>Promise.all([fetchPhones(),fetchStatus()])).then(()=>{delete one.busy[id];one.key="";onePaint();});
}
function oneSwitch(id,on){
  if(!one.busy[id])$(id).setAttribute("aria-checked",String(!!on));
}
function oneFlip(id){
  var on=$(id).getAttribute("aria-checked")!=="true";
  $(id).setAttribute("aria-checked",String(on));
  return on;
}
function oneSelect(id,value,options){
  var s=$(id);
  if(one.busy[id]||one.asking===id||document.activeElement===s&&s.dataset.ext===one.ext)return;
  s.dataset.ext=one.ext;
  s.textContent="";
  options.forEach(o=>{s.append(dom("option",{value:o[0],text:o[1]}));});
  s.value=value;
}
function oneTargets(value,first,m){
  var out=[["",first]],d=sig.status.peek()||{};
  Object.keys(m).forEach(k=>{if(k!==one.ext)out.push([k,"Send to "+phoneName(m[k])]);});
  (d.groups||[]).forEach(g=>{out.push([g.extension,"Send to group "+g.extension]);});
  if(value&&!out.some(o=>o[0]===value))out.push([value,"Send to "+value]);
  out.push(["?","Another number…"]);
  return out;
}
function onePaint(){
  if(!one.ext)return;
  var m=phoneIndex(),p=m[one.ext],d=sig.status.peek();
  if(!d)return;
  $("one-none").hidden=!!p||!canWrite();
  $("one-body").hidden=!p;
  if(!p)return;
  var key=JSON.stringify([m,d.groups,one.edit,one.ringing,canWrite()]);
  if(key===one.key)return;
  one.key=key;
  var name=phoneName(p),line=phoneLine(p,m);
  $("one-name").textContent=name;
  document.title=name+" - Pocket-Dial";
  $("one-line").textContent=line[0]==="live"?line[1]+".":!p.reg?"Not connected. Show its setup code to connect a phone.":p.dnd?"Not taking calls right now.":p.fwd.always?"Every call goes to "+nameOf(p.fwd.always,m)+".":"Other phones reach it by dialing "+p.ext+".";
  var art=$("one-art");
  art.textContent="";
  art.append(phoneSvg(p.color,p.st==="Connected"));
  art.className=(one.ringing||(p.st==="Invited"&&!p.caller)?"shake":"")+(p.reg?"":" ph off");
  $("one-ring").hidden=!p.reg;
  $("one-ring").textContent=one.ringing?"Stop ringing":"Ring it now";
  $("one-hang").hidden=!inCall(p);
  oneSwitch("one-dnd",p.dnd);
  oneSwitch("one-vm",p.vm);
  oneSwitch("one-outside",p.outside);
  oneSelect("one-always",p.fwd.always,oneTargets(p.fwd.always,"No, ring here",m));
  oneSelect("one-noanswer",p.fwd.noanswer,oneTargets(p.fwd.noanswer,p.vm?"Take a message":"Just stop ringing",m));
  oneSelect("one-busy",p.fwd.busy,oneTargets(p.fwd.busy,p.vm?"Take a message":"Busy tone",m));
  var secs=["10","15","20","30","45","60","90"],now=p.fwd.timeout||"20";
  if(secs.indexOf(now)<0)secs.push(now);
  oneSelect("one-timeout",now,secs.map(s=>[s,s+" seconds"]));
  $("one-vm-hint").textContent=p.vm?"When nobody answers, or it’s busy":"Off: callers can’t leave a message";
  $("one-vm-how").hidden=!p.vm;
  var on=p.password;
  $("one-pw-on").hidden=!on||one.edit;
  $("one-pw-form").hidden=on&&!one.edit;
  $("one-pw-cancel").hidden=!on;
  $("one-pw-why").textContent=on?"Type a new password. The phone has to be set up again with it.":p.reg?"There’s no password, so another phone on your network could take this number. After you set one, this phone needs its setup code again.":"There’s no password, so another phone on your network could take this number. Set one to stop that.";
  if(document.activeElement!==$("one-new")&&$("one-new").dataset.ext!==one.ext+name){$("one-new").value=p.name;$("one-new").dataset.ext=one.ext+name;}
  paintPicker(null,$("one-cols"),"",p.color,(k,v)=>oneSaveLook(phoneIndex()[one.ext].name,v));
  $("one-addr").textContent=p.reg&&p.addr?"Number "+p.ext+", connected from "+p.addr:"Number "+p.ext;
}
function oneSaveLook(name,color){
  if(!canWrite()){openLogin("Log in to change this.");return;}
  oneSend("look","/api/phones",{name:name||"Phone "+one.ext,color:color});
}
function oneForward(trigger,target){
  one.asking="";
  $("one-other").hidden=true;
  oneSend("one-"+trigger,"/api/forward",{trigger:trigger,target:target});
}
["always","noanswer","busy","timeout"].forEach(t=>{
  $("one-"+t).addEventListener("change",e=>{
    if(e.target.value!=="?"){oneForward(t,e.target.value);return;}
    one.asking="one-"+t;
    $("one-other").hidden=false;
    $("one-other-num").value="";
    $("one-other-num").focus();
  });
});
$("one-other-save").addEventListener("click",()=>{
  var v=$("one-other-num").value.replace(/[\s().-]/g,"");
  if(!/^[+]?[\d*#]{2,20}$/.test(v)){setMsg("one-msg","That isn’t a number this phone could dial.","");return;}
  oneForward(one.asking.slice(4),v);
});
$("one-other-no").addEventListener("click",()=>{one.asking="";$("one-other").hidden=true;one.key="";onePaint();});
$("one-dnd").addEventListener("click",()=>{oneSend("one-dnd","/api/dnd",{on:oneFlip("one-dnd")?1:0});});
$("one-vm").addEventListener("click",()=>{oneSend("one-vm","/api/voicemail",{on:oneFlip("one-vm")?1:0});});
$("one-outside").addEventListener("click",()=>{oneSend("one-outside","/api/phones/outside",{on:oneFlip("one-outside")?1:0});});
$("one-code").addEventListener("click",()=>{nav.show("add/"+encodeURIComponent(one.ext),true);});
$("one-hang").addEventListener("click",e=>{ui.arm(e.target,"Hang up its call",()=>oneSend("kill","/api/kill",{},"Hung up."));});
$("one-new-save").addEventListener("click",()=>{
  var v=$("one-new").value.trim(),p=phoneIndex()[one.ext];
  if(!v){setMsg("one-msg","A phone needs a name.","");return;}
  $("one-new").blur();
  oneSaveLook(v,p.color);
});
$("one-ring").addEventListener("click",()=>{
  var stop=one.ringing;
  one.ringing=!stop;
  one.key="";
  onePaint();
  post("/api/phones/ring",stop?oneBody({stop:1}):oneBody()).catch(e=>{one.ringing=false;one.key="";onePaint();setMsg("one-msg","Could not ring it: "+e.message,msgCls(e));});
});
$("one-pw-make").addEventListener("click",()=>{$("one-pw").value=makePassword();});
$("one-pw-change").addEventListener("click",()=>{one.edit=true;onePaint();$("one-pw").focus();});
$("one-pw-cancel").addEventListener("click",()=>{one.edit=false;$("one-pw").value="";onePaint();});
$("one-pw-save").addEventListener("click",()=>{
  var v=$("one-pw").value;
  if(!/^[\x21-\x7e]{8,32}$/.test(v)){setMsg("one-pw-msg","Use 8 to 32 letters, numbers or symbols, with no spaces.","");return;}
  setMsg("one-pw-msg","Saving…","");
  post("/api/phones/password",oneBody({password:v})).then(()=>fetchPhones()).then(()=>{
    one.edit=false;
    $("one-pw").value="";
    setMsg("one-pw-msg","","");
    /* The phone has to learn the new password: go straight to its code. */
    addPassFor={ext:one.ext,pass:v};
    nav.show("add/"+encodeURIComponent(one.ext),true);
  }).catch(fm("one-pw-msg","Not saved: "));
});
$("one-pw-off").addEventListener("click",e=>{ui.arm(e.target,"Turn the password off",()=>{
  post("/api/phones/password",oneBody({password:""})).then(()=>fetchPhones()).then(()=>{setMsg("one-pw-msg","","");one.key="";onePaint();}).catch(fm("one-pw-msg","Not changed: "));
});});
$("one-remove").addEventListener("click",e=>{ui.arm(e.target,"Remove this phone",()=>{
  var name=$("one-name").textContent;
  post("/api/phones/remove",oneBody()).then(()=>Promise.all([fetchPhones(),fetchStatus()])).then(()=>{ui.toast(name+" was removed.","ok");nav.show("phones",true);}).catch(fm("one-msg","Not removed: "));
});});
store.effect(()=>{
  var n=sig.nav.get(),here=/^phone\//.test(n);
  sig.status.get();sig.book.get();sig.admin.get();
  if(!here){one.ext="";return;}
  if(one.ext!==nav.arg){
    Object.assign(one,{ext:nav.arg,edit:false,busy:{},key:"",asking:"",ringing:false});
    $("one-other").hidden=true;
    $("one-pw").value="";
    ["one-msg","one-pw-msg"].forEach(i=>setMsg(i,"",""));
    fetchPhones();
  }
  onePaint();
});
/* While a test ring is on, follow it, so the button goes back when the phone is hung up. */
setInterval(()=>{
  if(!one.ext||!one.ringing||document.hidden)return;
  getJson("/api/phones/ring").then(r=>{
    if(r.extension===one.ext&&(r.state==="ringing"||r.state==="answered"))return;
    one.ringing=false;
    one.key="";
    onePaint();
  }).catch(()=>{});
},1500);
