/* 10-phones: the shelf of phones, and what every page needs to talk about one: its name, color and state.
   Reads sig.status (who is connected, calls, settings), sig.book (names and colors) and sig.admin.
   Names, numbers and addresses can come from other people's phones: they only ever go in as text. */
var COLORS=[["red","#c8372d"],["yellow","#e9b32a"],["green","#6f8f4e"],["blue","#3d7fae"],["cream","#eadfc4"],["black","#38404c"]];
var SERVICES={"777":"the echo test","999":"every phone","997":"every phone","888":"the meeting room","796":"voicemail","911":"911","933":"the 911 test line","555":"an outside line","440":"a tone"};

/* dom("p",{class:"m",text:"hi",onclick:fn},child,...) */
function dom(tag,o,...kids){
  var e=mk(tag);
  Object.keys(o||{}).forEach(k=>{
    var v=o[k];
    if(v==null||v===false)return;
    if(k==="text")e.textContent=v;
    else if(k.slice(0,2)==="on")e.addEventListener(k.slice(2),v);
    else e.setAttribute(k,v===true?"":v);
  });
  if(tag==="button")e.type="button";
  kids.forEach(c=>{if(c)e.append(c);});
  return e;
}
/* A desk phone in color number c; up lifts the handset. Fixed markup, no outside text. */
function phoneSvg(c,up){
  var k=(COLORS[c]||COLORS[0])[1],keys="";
  for(var y=0;y<4;y++)for(var x=0;x<3;x++)keys+='<rect x="'+(70+x*22)+'" y="'+(82+y*16)+'" width="16" height="11" rx="3.5" fill="#fff"/>';
  var t=mk("div");
  t.innerHTML='<svg class="set" viewBox="0 0 200 168" aria-hidden="true"><ellipse cx="100" cy="160" rx="84" ry="6" fill="#152238" opacity=".16"/><path d="M48 44h104c8 0 13 5 15 12l17 84c2 10-4 17-14 17H30c-10 0-16-7-14-17l17-84c2-7 7-12 15-12z" fill="'+k+'"/><path d="M17 136l-1 4c-2 10 4 17 14 17h140c10 0 16-7 14-17l-1-4c0 8-6 12-14 12H31c-8 0-14-4-14-12z" fill="#152238" opacity=".2"/><rect x="60" y="73" width="80" height="75" rx="10" fill="#152238" opacity=".22"/>'+keys+'<g'+(up?' transform="translate(0 -8) rotate(-7 100 30)"':"")+'><path d="M22 20c0-9 7-14 16-14h22c8 0 12 4 14 10 1 4 4 5 8 5h36c4 0 7-1 8-5 2-6 6-10 14-10h22c9 0 16 5 16 14v18c0 8-5 12-13 12h-26c-7 0-10-3-12-7s-5-6-9-6H82c-4 0-7 2-9 6s-5 7-12 7H35c-8 0-13-4-13-12z" fill="'+k+'"/><path d="M22 32v6c0 8 5 12 13 12h26c7 0 10-3 12-7s5-6 9-6h36c4 0 7 2 9 6s5 7 12 7h26c8 0 13-4 13-12v-6c0 8-5 11-13 11h-26c-7 0-10-3-12-7s-5-6-9-6H82c-4 0-7 2-9 6s-5 7-12 7H35c-8 0-13-3-13-11z" fill="#152238" opacity=".24"/></g></svg>';
  return t.firstChild;
}
/* Every phone the box knows: saved by name, connected now, or carrying a setting. Keyed by extension. */
function phoneIndex(){
  var d=sig.status.peek()||{},m=Object.create(null);
  const at=n=>{
    n=String(n);
    if(!m[n])m[n]={ext:n,name:"",color:(parseInt(n,10)||0)%6,reg:false,addr:"",dnd:false,vm:false,password:false,secured:false,outside:true,fwd:{always:"",busy:"",noanswer:"",timeout:""},st:"",peer:"",caller:false,parked:""};
    return m[n];
  };
  sig.book.peek().forEach(b=>{Object.assign(at(b.ext),{name:b.name||"",color:b.color,password:!!b.password,secured:!!b.secured,outside:b.outside!==false,saved:true});});
  (d.clients||[]).forEach(c=>{var p=at(c.number);p.reg=true;p.addr=c.address||"";});
  (d.dnd||[]).forEach(n=>{at(n).dnd=true;});
  (d.voicemail||[]).forEach(n=>{at(n).vm=true;});
  (d.forwards||[]).forEach(f=>{at(f.extension).fwd={always:String(f.always||""),busy:String(f.busy||""),noanswer:String(f.noanswer||""),timeout:f.noAnswerSeconds?String(f.noAnswerSeconds):""};});
  (d.sessions||[]).forEach(s=>{
    var a=m[s.caller],b=m[s.callee];
    if(a){a.st=s.state||"";a.peer=String(s.callee);a.caller=true;}
    if(b){b.st=s.state||"";b.peer=String(s.caller);b.caller=false;}
  });
  (d.parkedCalls||[]).forEach(p=>{if(m[p.parkedExt])m[p.parkedExt].parked=String(p.orbit);});
  return m;
}
function phoneList(){
  var m=phoneIndex();
  return Object.keys(m).sort((a,b)=>(parseInt(a,10)||0)-(parseInt(b,10)||0)).map(k=>m[k]);
}
function phoneName(p){
  return p.name||"Phone "+p.ext;
}
/* What to call any number in a sentence: a phone's name, a service, or the number itself. */
function nameOf(n,m){
  n=String(n);
  var p=(m||phoneIndex())[n];
  if(p)return phoneName(p);
  if(/^70\d$/.test(n))return "the hold shelf";
  if(/^98\d$/.test(n))return "a group page";
  return SERVICES[n]||n;
}
function inCall(p){
  return p.st==="Connected"||p.st==="Invited";
}
function phoneLine(p,m){
  if(p.parked)return ["live","On hold at "+p.parked];
  if(p.st==="Connected")return ["live","Talking to "+nameOf(p.peer,m)];
  if(p.st==="Invited")return ["live",p.caller?"Calling "+nameOf(p.peer,m):"Ringing…"];
  if(!p.reg)return ["off","Not connected"];
  if(p.dnd)return ["","Do not disturb"];
  if(p.fwd.always)return ["","Sent to "+nameOf(p.fwd.always,m)];
  return ["","Dial "+p.ext];
}
function shelfTitle(list,d,m){
  var calls=(d.sessions||[]).filter(s=>s.state==="Connected"||s.state==="Invited");
  if(calls.length>1)return calls.length+" calls right now";
  if(calls.length)return nameOf(calls[0].caller,m)+(calls[0].state==="Invited"?" is calling ":" is talking to ")+nameOf(calls[0].callee,m);
  if(!list.length)return "Let’s add your first phone";
  var on=list.filter(p=>p.reg).length;
  if(!on)return list.length===1?"Your phone isn’t connected":"None of your phones are connected";
  if(list.length===1)return "One phone down. Add another and call it.";
  return "All quiet";
}
var shelfKey="";
function renderBoard(d){
  var hidden=d.rosterVisible===false||!canWrite(),m=phoneIndex(),list=hidden?[]:phoneList();
  var title=hidden?String(d.clientCount||0)+(d.clientCount===1?' phone':' phones')+' registered. Log in to see them.':shelfTitle(list,d,m);
  if($("shelf-title").textContent!==title)$("shelf-title").textContent=title;
  $("shelf-login").hidden=!hidden;
  $("shelf").hidden=hidden;
  $("shelf-hint").textContent=hidden||!list.length?"":"Tap a phone to change it.";
  var key=JSON.stringify([hidden,list.map(p=>[p.ext,p.name,p.color,phoneLine(p,m),inCall(p),p.caller]),(d.sessions||[]).map(s=>[s.caller,s.callee,s.state])]);
  if(key===shelfKey)return;
  shelfKey=key;
  /* The phones are rebuilt: put the keyboard back where it was. */
  var shelf=$("shelf"),act=document.activeElement,keep=shelf.contains(act)?act.getAttribute("data-ext")||"add":"";
  shelf.querySelectorAll(".ph").forEach(e=>e.remove());
  list.forEach(p=>{
    var l=phoneLine(p,m),ringing=p.st==="Invited"&&!p.caller;
    $("cord").before(dom("button",{class:"ph "+l[0]+(ringing?" shake":""),"data-ext":p.ext,"data-go":"phone/"+encodeURIComponent(p.ext)},phoneSvg(p.color,inCall(p)&&!ringing),dom("strong",{text:phoneName(p)}),dom("span",{text:l[1]})));
  });
  var plus=dom("button",{class:"ph","data-go":"add"},dom("div",{class:"plus"},dom("i",{text:"+","aria-hidden":"true"})),dom("strong",{text:"Add a phone"}));
  $("cord").before(plus);
  if(keep){
    var back=[].find.call(shelf.querySelectorAll(".ph"),e=>(e.getAttribute("data-ext")||"add")===keep);
    (back||plus).focus();
  }
  drawCords();
}
/* A curly cord between the two phones of each call. Decoration: the words under each phone say the same. */
function cordPath(a,b){
  if(a[0]>b[0]){var t=a;a=b;b=t;}
  var w=a[2]*.42,x0=a[0]+w,x1=b[0]-w;
  if(x1-x0<6){x0=a[0]+w*.2;x1=b[0]+w*.2+1;}
  var len=Math.hypot(x1-x0,b[1]-a[1]),n=Math.max(4,Math.round(len/11)),sag=Math.min(46,len*.28),d="",steps=n*14;
  for(var i=0;i<=steps;i++){
    var u=i/steps,r=u*n*2*Math.PI,f=Math.min(1,u*8,(1-u)*8);
    d+=(i?"L":"M")+(x0+(x1-x0)*u-8*f*Math.sin(r)).toFixed(1)+" "+(a[1]+(b[1]-a[1])*u+sag*4*u*(1-u)+8*f*(Math.cos(r)-1)).toFixed(1);
  }
  return d;
}
function drawCords(){
  var svg=$("cord"),d=sig.status.peek();
  svg.textContent="";
  if(!d||$("sec-phones").hidden)return;
  var box=svg.getBoundingClientRect();
  const spot=ext=>{
    var e=[].find.call($("shelf").querySelectorAll("[data-ext]"),x=>x.getAttribute("data-ext")===String(ext));
    if(!e)return null;
    var r=e.querySelector("svg").getBoundingClientRect();
    return [r.left-box.left+r.width/2,r.top-box.top+r.height*.16,r.width];
  };
  (d.sessions||[]).forEach(s=>{
    var a=spot(s.caller),b=spot(s.callee);
    if(!a||!b||a===b||(s.state!=="Connected"&&s.state!=="Invited"))return;
    var p=document.createElementNS("http://www.w3.org/2000/svg","path");
    p.setAttribute("d",cordPath(a,b));
    svg.append(p);
  });
}
/* Name suggestions and the six colors, for the setup steps and the phone page. pick(kind,value) reports a choice. */
var NAME_IDEAS=["Kitchen","Front desk","Workshop","Office","Upstairs","Garage"];
function paintPicker(ideas,cols,name,color,pick){
  if(!cols.children.length){
    if(ideas)NAME_IDEAS.forEach(n=>{ideas.append(dom("button",{text:n,onclick:()=>pick("name",n)}));});
    COLORS.forEach((c,i)=>{cols.append(dom("button",{"aria-label":c[0],title:c[0],style:"background:"+c[1],onclick:()=>pick("color",i)}));});
  }
  if(ideas)[].forEach.call(ideas.children,b=>{b.setAttribute("aria-pressed",String(b.textContent===name));});
  [].forEach.call(cols.children,(b,i)=>{b.setAttribute("aria-pressed",String(i===color));});
}
/* Phones as on/off chips that write a comma list into a text field. The field still takes typed numbers. */
function phoneChips(box,input){
  var now=input.value.split(/[\s,]+/).filter(Boolean);
  box.textContent="";
  phoneList().forEach(p=>{
    box.append(dom("button",{text:phoneName(p),"aria-pressed":String(now.indexOf(p.ext)>=0),onclick:e=>{
      var v=input.value.split(/[\s,]+/).filter(Boolean),i=v.indexOf(p.ext);
      if(i<0)v.push(p.ext);else v.splice(i,1);
      input.value=v.join(",");
      e.target.setAttribute("aria-pressed",String(i<0));
      input.dispatchEvent(new Event("input"));
    }}));
  });
}
window.addEventListener("resize",drawCords);
store.effect(()=>{
  var d=sig.status.get();
  sig.book.get();sig.admin.get();
  if(d)renderBoard(d);
});
store.effect(()=>{if(sig.nav.get()==="phones")drawCords();});
/* A name given on another computer or on the box's own screen shows up here too. */
poll.register("/api/phones",15000,d=>{if(d)sig.book.set(d.phones||[]);},"phones");
$("setup-art").append(phoneSvg(0));
