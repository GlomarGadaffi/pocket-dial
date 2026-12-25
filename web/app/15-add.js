/* 15-add: set up a phone in four steps: name it, scan its code, hear it ring, hear yourself.
   #add starts a new phone. #add/1001 opens at the code for a phone that already has a name.
   Routes: POST /api/phones, /api/phones/code, /api/phones/password, /api/phones/ring; GET /api/phones/ring,
   /api/registrar (whether every phone needs a password). */
var add={step:1,ext:"",name:"",color:0,pass:"",wasOn:false,mode:"",poll:0,heard:false,back:"phones"};

/* A password just typed on the phone page, so the settings for a desk phone can show it once. Never stored. */
var addPassFor=null;

/* The first free number from 1001 up, clear of phones, groups and reserved numbers. */
function addFreeExt(){
  var m=phoneIndex(),d=sig.status.peek()||{},used={};
  (d.groups||[]).forEach(g=>{used[g.extension]=1;});
  for(var n=1001;n<9999;n++)if(!m[n]&&!used[n])return String(n);
  return "";
}
function addShow(step){
  add.step=step;
  for(var i=1;i<5;i++)$("add-"+i).hidden=i!==step;
  clearInterval(add.poll);
  add.poll=0;
  addArt();
  if(step===3)add.poll=setInterval(addRingPoll,1000);
  var h=$("add-"+step).querySelector("h1");
  h.tabIndex=-1;
  if(!$("sec-add").hidden)h.focus();
}
function addArt(){
  var art=$("add-art");
  art.textContent="";
  art.classList.toggle("shake",add.step===3&&!add.heard);
  art.append(phoneSvg(add.color,add.step===3&&add.heard),dom("b",{text:add.name||"Your phone"}),dom("span",{class:"m",text:"Dial "+add.ext}));
}
function addPaint(){
  $("add-num").textContent=add.ext;
  paintPicker($("add-ideas"),$("add-cols"),add.name,add.color,(k,v)=>{
    add[k]=v;
    if(k==="name")$("add-name").value=v;
    addPaint();
  });
  addArt();
}
function addOpen(ext){
  var list=phoneList(),p=ext&&phoneIndex()[ext];
  add.heard=false;
  add.pass="";
  add.mode="";
  getJson("/api/registrar").then(r=>{add.mode=r.mode||"";addServer();}).catch(()=>{});
  if(p){
    Object.assign(add,{ext:p.ext,name:phoneName(p),color:p.color,back:"phone/"+encodeURIComponent(p.ext)});
    if(addPassFor&&addPassFor.ext===p.ext)add.pass=addPassFor.pass;
    addPassFor=null;
    return addCode();
  }
  var used=list.map(x=>x.color),free=COLORS.findIndex((c,i)=>used.indexOf(i)<0);
  Object.assign(add,{ext:addFreeExt(),name:"",color:free<0?0:free,back:"phones"});
  $("add-title").textContent=list.length?"Add a phone":"Now, your first phone";
  $("add-name").value="";
  $("add-ext").value=add.ext;
  setMsg("add-msg","","");
  addPaint();
  addShow(1);
}
function addSave(){
  var name=add.name.trim(),ext=add.ext;
  if(!name){setMsg("add-msg","Give it a name first.","");$("add-name").focus();return;}
  if(!/^\d{2,6}$/.test(ext)){setMsg("add-msg","The number has to be 2 to 6 digits.","");return;}
  if(phoneIndex()[ext]&&phoneIndex()[ext].saved){setMsg("add-msg","Another phone already has number "+ext+".","");return;}
  add.name=name;
  $("add-next").disabled=true;
  post("/api/phones",{extension:ext,name:name,color:add.color}).then(()=>{
    /* When the box asks every phone for a password, this one gets one too. */
    if(add.mode!=="secure")return null;
    var pass=makePassword();
    return post("/api/phones/password",{extension:ext,password:pass}).then(()=>{add.pass=pass;});
  }).then(()=>fetchPhones()).then(()=>addCode()).catch(fm("add-msg","")).then(()=>{$("add-next").disabled=false;});
}
function addServer(){
  var d=sig.status.peek()||{},p=phoneIndex()[add.ext]||{},ip=d.ip&&d.ip!=="0.0.0.0"?d.ip:location.hostname;
  $("add-server").textContent=ip+(d.port&&d.port!==5060?":"+d.port:"");
  $("add-user").textContent=add.ext;
  $("add-pass").textContent=add.pass||(p.password||add.mode==="secure"?"The one you set for this phone":"Leave blank");
  return ip;
}
function addCode(){
  var ip=addServer(),box=$("add-qr"),p=phoneIndex()[add.ext];
  add.wasOn=!!(p&&p.reg);
  addShow(2);
  addWait();
  box.textContent="One moment…";
  setMsg("add-code-msg","","");
  return post("/api/phones/code",{extension:add.ext}).then(r=>{
    var url="http://"+ip+(location.port?":"+location.port:"")+r.path;
    box.textContent="";
    box.append(qrSvg(url,"Setup code for "+add.name));
    $("add-link").href=url;
  }).catch(e=>{
    box.textContent="";
    box.append(dom("button",{class:"btn w",text:"Try again",onclick:addCode}));
    setMsg("add-code-msg","Could not make the code: "+e.message,msgCls(e));
  });
}
/* A phone that connects while the code is up starts the ring by itself. */
function addWait(){
  if(add.step!==2||$("sec-add").hidden)return;
  var p=phoneIndex()[add.ext],on=!!(p&&p.reg);
  $("add-ring").hidden=!on;
  $("add-wait").textContent=on?"This phone is connected.":"Waiting for the phone to connect…";
  if(!on)add.wasOn=false;
  else if(!add.wasOn)addRing();
}
function addRing(){
  add.heard=false;
  add.seen="";
  post("/api/phones/ring",{extension:add.ext}).then(()=>{
    $("add-ring-title").textContent=add.name+" is ringing. Pick it up!";
    $("add-ring-text").textContent="Then say something. You should hear your own voice come back.";
    addShow(3);
  }).catch(e=>{
    add.wasOn=true;
    if(add.step===2)setMsg("add-code-msg","Could not ring it: "+e.message,msgCls(e));
    else addHelp("Could not ring it: "+e.message);
  });
}
function addHelp(why){
  addShow(4);
  setMsg("add-help-msg",why||"","");
}
function addRingPoll(){
  if(document.hidden)return;
  if($("sec-add").hidden){addStop();return;}
  getJson("/api/phones/ring").then(r=>{
    if(add.step!==3)return;
    var st=r.extension===add.ext?r.state:"idle";
    if(st==="answered"&&!add.heard){
      add.heard=true;
      $("add-ring-title").textContent="Say something. Can you hear yourself?";
      $("add-ring-text").textContent="Your voice should come back a moment later.";
      addArt();
    }else if(st==="refused"||(st==="idle"&&!add.heard))addHelp("Nobody picked up.");
  }).catch(()=>{});
}
function addStop(){
  clearInterval(add.poll);
  add.poll=0;
  post("/api/phones/ring",{extension:add.ext,stop:1}).catch(()=>{});
}
function addDone(){
  if(add.step>2)addStop();
  nav.show(add.back,true);
}
/* Three easy words and four digits: about 34 bits, easy to read out loud and type on a phone. */
var PASS_WORDS="amber anchor apple arrow autumn badger bakery banjo barley basket beacon berry bishop blanket bottle branch brick bridge bronze bucket butter button cabin cactus camera candle canoe canyon carbon carrot castle cedar cherry chimney cider cinder clover cobalt coffee comet copper coral cotton cougar cradle cricket crystal daisy dancer desert dolphin dragon eagle echo ember falcon feather fennel ferry fiddle finch flannel forest fossil fox galaxy garden garnet ginger glacier granite grape guitar hammer harbor hazel helmet heron hickory honey indigo island ivory jacket jasmine jungle kettle kitten ladder lagoon lantern lemon lilac linen lizard lobster magnet mango maple marble meadow melon mirror mitten monkey nectar needle nickel oak oasis olive onion orange orchid otter owl paddle panda paper parrot pebble pepper piano pickle pigeon pilot pine planet plum pocket pony poppy potato prairie pumpkin puzzle quartz quilt rabbit raccoon radish raven ribbon river robin rocket saddle salmon sapphire scarf shadow silver sparrow spruce squid stable sunset swallow tango teapot thistle thunder tiger timber tomato tulip tunnel turtle umbrella valley vanilla velvet violet violin walnut willow window winter wizard yellow zebra zipper".split(" ");
function makePassword(){
  var r=new Uint32Array(4);
  crypto.getRandomValues(r);
  const w=i=>PASS_WORDS[r[i]%PASS_WORDS.length];
  return w(0)+"-"+w(1)+"-"+w(2)+"-"+(1000+r[3]%9000);
}
$("add-name").addEventListener("input",e=>{add.name=e.target.value;addPaint();});
$("add-name").addEventListener("keydown",e=>{if(e.key==="Enter")addSave();});
$("add-ext").addEventListener("input",e=>{add.ext=e.target.value.trim();addPaint();});
$("add-next").addEventListener("click",addSave);
$("add-back").addEventListener("click",()=>{nav.show(add.back,true);});
$("add-later").addEventListener("click",()=>{nav.show(add.back,true);});
$("add-ring").addEventListener("click",addRing);
$("add-yes").addEventListener("click",()=>{ui.toast(add.name+" is ready.","ok");addDone();});
$("add-no").addEventListener("click",()=>{addStop();addHelp("");});
$("add-again").addEventListener("click",addRing);
$("add-skip").addEventListener("click",addDone);
/* Opens once per visit, and only when the phones are known, so the free number is really free. */
var addAt="";
store.effect(()=>{
  var n=sig.nav.get(),d=sig.status.get();
  sig.admin.get();
  var on=/^add(\/|$)/.test(n);
  if(!on){
    if(addAt&&add.step===3)addStop();
    addAt="";
    return;
  }
  if(!d||!canWrite())return;
  if(addAt===n){addWait();return;}
  addAt=n;
  fetchPhones().then(()=>{if(addAt===n)addOpen(nav.arg);});
});
