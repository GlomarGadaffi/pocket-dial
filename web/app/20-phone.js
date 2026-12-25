/* 20-phone: everything about one phone, at #phone/<extension>.
   Routes: POST /api/dnd, /api/voicemail, /api/forward, /api/kill, /api/phones, /api/phones/password,
   /api/phones/outside, /api/phones/ring, /api/phones/remove. State comes from phoneIndex(). */
var one={ext:"",edit:false,busy:{},key:"",asking:"",ringing:false};

function oneBody(more){
  return Object.assign({extension:one.ext},more);
}
/* The message goes right under the control it is about, or under the name. */
function oneSay(id,txt,cls){
  var row=id&&$(id)&&$(id).closest(".line"),m=$("one-msg");
  if(row)row.after(m);else $("one-line").after(m);
  setMsg("one-msg",txt,cls);
}
/* Sends one change, holds that control still until the next status read shows it. A refusal puts the control back
   to what the box has, even while it is in use, and says why. */
function oneSend(id,path,body,done){
  var ext=one.ext;
  one.busy[id]=true;
  oneSay("","","");
  return post(path,oneBody(body)).then(()=>{if(done)ui.toast(done,"ok");},e=>{if(one.ext===ext)oneSay(id,"Not saved. "+e.message,msgCls(e));})
    .then(()=>Promise.all([fetchPhones(),fetchStatus()])).then(()=>{
      delete one.busy[id];
      if($(id))$(id).dataset.ext="";
      one.key="";
      onePaint();
    });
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
  $("one-line").textContent=line[0]==="live"?line[1]+".":!p.reg?"Not connected yet.":p.dnd?"Not taking calls right now.":p.fwd.always?"Every call goes to "+nameOf(p.fwd.always,m)+".":"Other phones reach it by dialing "+p.ext+".";
  var art=$("one-art");
  art.textContent="";
  art.append(phoneSvg(p.color,p.st==="Connected"||p.st==="Held"));
  art.className=(one.ringing||(p.st==="Invited"&&!p.caller)?"shake":"")+(p.reg?"":" ph off");
  $("one-ring").hidden=!p.reg;
  $("one-code").textContent=p.reg?"Show setup code":"Finish setting up";
  $("one-code").className=p.reg?"btn w":"btn btn-primary";
  $("one-ring").textContent=one.ringing?"Stop ringing":"Ring it now";
  $("one-hang").hidden=p.st!=="Connected"&&p.st!=="Held";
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
  /* "secured" without a password set here: the box asks this phone for one, and this page does not know it. */
  var on=p.password;
  $("one-pw-on").hidden=!on||one.edit;
  $("one-pw-form").hidden=on&&!one.edit;
  $("one-pw-cancel").hidden=!on;
  $("one-pw-why").textContent=on?"Type a new password. Then set the phone up again with it. Until you do, it may not be able to call anyone, 911 included.":p.secured?"This box asks this phone for a password, and none was set on this page. If the phone can’t connect, set one here.":p.reg?"There’s no password, so another phone on your network could take this number. After you set one, this phone needs its setup code again. Until it has it, it may not be able to call anyone, 911 included.":"There’s no password, so another phone on your network could take this number. Set one to stop that.";
  if(document.activeElement!==$("one-new")&&$("one-new").dataset.ext!==one.ext+name){$("one-new").value=p.name;$("one-new").dataset.ext=one.ext+name;}
  paintPicker(null,$("one-cols"),"",p.color,(k,v)=>oneSaveLook(phoneIndex()[one.ext].name,v));
  $("one-addr").textContent=p.reg&&p.addr?"Number "+p.ext+", connected from "+p.addr:"Number "+p.ext;
}
function oneSaveLook(name,color){
  if(!canWrite()){openLogin("Log in to change this.");return;}
  oneSend("look","/api/phones",{name:name||"Phone "+one.ext,color:color});
}
/* Closes "Send to which number?" and puts the keyboard back on the list that opened it. */
function oneAskEnd(){
  var s=one.asking&&$(one.asking);
  one.asking="";
  if(s&&!$("one-other").hidden)s.focus();
  $("one-other").hidden=true;
}
function oneForward(trigger,target){
  oneAskEnd();
  oneSend("one-"+trigger,"/api/forward",{trigger:trigger,target:target});
}
/* Arrow keys pass over every choice on the way, so with the keyboard a choice counts on Enter or on leaving. */
["always","noanswer","busy","timeout"].forEach(t=>{
  var s=$("one-"+t),keys=false,wait=false;
  const take=()=>{
    wait=false;
    if(s.value!=="?"){oneForward(t,s.value);return;}
    one.asking="one-"+t;
    s.closest(".line").after($("one-other"));
    setMsg("one-other-msg","","");
    $("one-other").hidden=false;
    $("one-other-num").value="";
    $("one-other-num").focus();
  };
  s.addEventListener("pointerdown",()=>{keys=false;});
  s.addEventListener("keydown",e=>{
    if(e.key==="Enter"&&wait){e.preventDefault();take();}
    else if(e.key!=="Tab"&&e.key!=="Shift")keys=true;
  });
  s.addEventListener("change",()=>{
    if(!keys){take();return;}
    wait=true;
    oneSay("one-"+t,"Press Enter to save.","");
  });
  s.addEventListener("blur",()=>{if(wait)take();});
});
$("one-other-save").addEventListener("click",()=>{
  var v=$("one-other-num").value.replace(/[\s().-]/g,"");
  if(!/^[+]?[\d*#]{2,20}$/.test(v)){setMsg("one-other-msg","Use digits only, like 1002 or 5550101234.","");$("one-other-num").focus();return;}
  oneForward(one.asking.slice(4),v);
});
$("one-other-no").addEventListener("click",()=>{var s=$(one.asking);oneAskEnd();s.dataset.ext="";one.key="";onePaint();});
$("one-dnd").addEventListener("click",()=>{oneSend("one-dnd","/api/dnd",{on:oneFlip("one-dnd")?1:0});});
$("one-vm").addEventListener("click",()=>{oneSend("one-vm","/api/voicemail",{on:oneFlip("one-vm")?1:0});});
$("one-outside").addEventListener("click",()=>{oneSend("one-outside","/api/phones/outside",{on:oneFlip("one-outside")?1:0});});
$("one-code").addEventListener("click",()=>{nav.show("add/"+encodeURIComponent(one.ext),true);});
$("one-hang").addEventListener("click",e=>{ui.arm(e.target,"Hang up its call",()=>{$("one-name").focus();oneSend("kill","/api/kill",{},"Hung up.");});});
$("one-new-save").addEventListener("click",()=>{
  var v=$("one-new").value.trim(),p=phoneIndex()[one.ext];
  if(!nameFits(v)){oneSay("","That name is too long.","");$("one-new").focus();return;}
  if(!v){oneSay("","A phone needs a name.","");$("one-new").focus();return;}
  $("one-new").blur();
  oneSaveLook(v,p.color);
});
$("one-ring").addEventListener("click",()=>{
  var stop=one.ringing;
  one.ringing=!stop;
  one.key="";
  onePaint();
  post("/api/phones/ring",stop?oneBody({stop:1}):oneBody()).catch(e=>{one.ringing=false;one.key="";onePaint();oneSay("","Could not ring it. "+e.message,msgCls(e));});
});
$("one-pw-make").addEventListener("click",()=>{$("one-pw").value=makePassword();});
$("one-pw-change").addEventListener("click",()=>{one.edit=true;onePaint();$("one-pw").focus();});
$("one-pw-cancel").addEventListener("click",()=>{one.edit=false;$("one-pw").value="";setMsg("one-pw-msg","","");onePaint();$("one-pw-change").focus();});
$("one-pw-save").addEventListener("click",()=>{
  var v=$("one-pw").value,ext=one.ext;
  if(!/^[\x21-\x7e]{8,32}$/.test(v)){setMsg("one-pw-msg","Use 8 to 32 letters, numbers or symbols, with no spaces.","");return;}
  setMsg("one-pw-msg","Saving…","");
  post("/api/phones/password",oneBody({password:v})).then(()=>fetchPhones()).then(()=>{
    if(one.ext!==ext)return;
    one.edit=false;
    $("one-pw").value="";
    setMsg("one-pw-msg","","");
    /* The phone has to learn the new password: go straight to its code. */
    addPassFor={ext:ext,pass:v};
    nav.show("add/"+encodeURIComponent(ext),true);
  }).catch(fm("one-pw-msg","Not saved. "));
});
$("one-pw-off").addEventListener("click",e=>{ui.arm(e.target,"Turn the password off",()=>{
  post("/api/phones/password",oneBody({password:""})).then(()=>fetchPhones()).then(()=>{setMsg("one-pw-msg","","");one.key="";onePaint();$("one-pw").focus();ui.toast("The password is off.","ok");}).catch(fm("one-pw-msg","Not changed. "));
});});
$("one-remove").addEventListener("click",e=>{ui.arm(e.target,"Remove this phone",()=>{
  var name=$("one-name").textContent,ext=one.ext;
  post("/api/phones/remove",oneBody()).then(()=>Promise.all([fetchPhones(),fetchStatus()])).then(()=>{ui.toast(name+" was removed.","ok");if(one.ext===ext)nav.show("phones",true);}).catch(e=>oneSay("","Not removed. "+e.message,msgCls(e)));
});});
store.effect(()=>{
  var n=sig.nav.get(),here=/^phone\//.test(n);
  sig.status.get();sig.book.get();sig.admin.get();
  if(one.ringing&&one.ext&&(!here||one.ext!==nav.arg)){one.ringing=false;post("/api/phones/ring",oneBody({stop:1})).catch(()=>{});}
  if(!here){one.ext="";return;}
  if(one.ext!==nav.arg){
    Object.assign(one,{ext:nav.arg,edit:false,busy:{},key:"",asking:"",ringing:false});
    $("one-other").hidden=true;
    $("one-pw").value="";
    oneSay("","","");
    setMsg("one-pw-msg","","");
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
