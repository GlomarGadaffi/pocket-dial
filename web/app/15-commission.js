/* 15-commission: the COMMISSIONING checklist on MAIN, from a new admin login to a working system.
   Reads sig.status, sig.cdr and sig.admin, plus GET /api/registrar (mode only) and, on a Wi-Fi build,
   GET /api/ap-security (secure only; the passphrase in that reply is never kept). It writes nothing to
   the board. Phones drop off and the call log rolls over, so the first four steps stay done in this
   browser once seen; the 911 and Wi-Fi steps always show the live setting. Hiding the panel hides no
   alarm and no 911 banner. */

var COMM_KEY="pd-commission";
var commMem={};
var commMode="";
var commApSecure=null;
var COMM_STEPS=["phone","phone2","echo","call","route","notify","wifi"];
/* Built-in numbers: a call to one is not a call between two phones. */
var COMM_BUILTIN=/^(440|555|777|796|888|997|999|70\d|98\d|911|933)$/;

function commLoad(){
  try{return JSON.parse(localStorage.getItem(COMM_KEY)||"{}")||{};}catch(e){return commMem;}
}
function commSave(s){
  commMem=s;
  try{localStorage.setItem(COMM_KEY,JSON.stringify(s));}catch(e){}
}

/* Live truth for each step; null means the step does not apply to this build or is not known yet. */
function commNow(d,cdr){
  var recs=(cdr&&cdr.recs)||[];
  var answered=recs.filter(r=>{return String(r.result||"").toLowerCase()==="answered";});
  var n=d.clientCount||0;
  return {
    phone:n>=1,
    phone2:n>=2,
    echo:answered.some(r=>{return String(r.callee)==="777";}),
    call:answered.some(r=>{return /^\d{2,6}$/.test(String(r.callee))&&!COMM_BUILTIN.test(String(r.callee));}),
    route:typeof d.emergencyRoute==="string"?d.emergencyRoute==="anchor":null,
    notify:typeof d.e911Configured==="boolean"?d.e911Configured:null,
    wifi:d.wifiCapable===true?commApSecure:null
  };
}

function commRender(){
  var a=sig.admin.get(),d=sig.status.get(),cdr=sig.cdr.get();
  var box=$("commission"),show=$("comm-show");
  if(!box||!show)return;
  if(a.needsSetup){commSave({});commMode="";commApSecure=null;}
  if(!d||!a.loggedIn||a.needsSetup){box.hidden=true;show.hidden=true;return;}
  var s=commLoad(),now=commNow(d,cdr),changed=false;
  ["phone","phone2","echo","call"].forEach(k=>{
    if(now[k]&&!s[k]){s[k]=1;changed=true;}
    now[k]=!!s[k];
  });
  if(changed)commSave(s);
  var done=0,total=0,next="";
  COMM_STEPS.forEach(k=>{
    var row=$("comm-"+k),v=now[k];
    row.hidden=v===null;
    if(v===null)return;
    total++;
    if(v)done++;
    else if(!next)next=k;
    var st=$("comm-"+k+"-st"),txt=v?"· DONE":next===k?"▲ NEXT":"■ TO DO";
    if(st.textContent!==txt)st.textContent=txt;
    row.className="comm-row"+(v?" done":next===k?" next":"");
  });
  var all=total>0&&done===total;
  var count=done+" of "+total+" done";
  if($("comm-count").textContent!==count)$("comm-count").textContent=count;
  box.hidden=!!s.hide||(all&&!s.open);
  show.hidden=!box.hidden;
  show.textContent="SETUP "+done+"/"+total;
  var ip=d.ip&&d.ip!=="0.0.0.0"?d.ip:location.hostname;
  if($("comm-ip").textContent!==ip)$("comm-ip").textContent=ip;
  $("comm-port").textContent=String(d.port||5060);
  $("comm-pass").textContent=commMode==="secure"?"the secret stored for that extension (Secure mode is on)":commMode==="learn"?"anything, or blank: a new phone is not asked for one":"checking…";
  $("comm-wait").hidden=typeof d.emergencyRoute==="string";
}

function commFetch(){
  if(!canWrite())return;
  getJson("/api/registrar").then(r=>{commMode=String(r.mode||"");commRender();}).catch(()=>{});
  var d=sig.status.peek();
  if(d&&d.wifiCapable===true)getJson("/api/ap-security").then(r=>{commApSecure=r.secure===true;commRender();}).catch(()=>{});
}

function commSetHidden(hide){
  var s=commLoad();
  s.hide=hide?1:0;
  s.open=hide?0:1;
  commSave(s);
  commRender();
  (hide?$("comm-show"):$("comm-hide")).focus();
}

$("comm-hide").addEventListener("click",()=>{commSetHidden(true);});
$("comm-show").addEventListener("click",()=>{commSetHidden(false);});
store.effect(()=>{commRender();});
store.effect(()=>{sig.admin.get();if(sig.nav.get()==="overview")commFetch();});
