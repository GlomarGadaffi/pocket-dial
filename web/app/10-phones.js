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
/* An unknown number's color can be anything another device made up, so it is always looked up here. */
function colorOf(c){
  return (COLORS[c]||COLORS[0])[1];
}
var PHONE_BODY="M48 44h104c8 0 13 5 15 12l17 84c2 10-4 17-14 17H30c-10 0-16-7-14-17l17-84c2-7 7-12 15-12z";
var PHONE_TOP="M22 20c0-9 7-14 16-14h22c8 0 12 4 14 10 1 4 4 5 8 5h36c4 0 7-1 8-5 2-6 6-10 14-10h22c9 0 16 5 16 14v18c0 8-5 12-13 12h-26c-7 0-10-3-12-7s-5-6-9-6H82c-4 0-7 2-9 6s-5 7-12 7H35c-8 0-13-4-13-12z";
/* A desk phone in color number c; up lifts the handset. Fixed markup, no outside text. */
function phoneSvg(c,up){
  var k=colorOf(c),keys="";
  for(var y=0;y<4;y++)for(var x=0;x<3;x++)keys+='<rect x="'+(70+x*22)+'" y="'+(82+y*16)+'" width="16" height="11" rx="3.5" fill="#fff"/>';
  var t=mk("div");
  t.innerHTML='<svg class="set" viewBox="0 0 200 168" aria-hidden="true"><ellipse cx="100" cy="160" rx="84" ry="6" fill="#152238" opacity=".16"/><path d="'+PHONE_BODY+'" fill="'+k+'"/><path d="M17 136l-1 4c-2 10 4 17 14 17h140c10 0 16-7 14-17l-1-4c0 8-6 12-14 12H31c-8 0-14-4-14-12z" fill="#152238" opacity=".2"/><rect x="60" y="73" width="80" height="75" rx="10" fill="#152238" opacity=".22"/>'+keys+'<g'+(up?' transform="translate(0 -8) rotate(-7 100 30)"':"")+'><path d="'+PHONE_TOP+'" fill="'+k+'"/><path d="M22 32v6c0 8 5 12 13 12h26c7 0 10-3 12-7s5-6 9-6h36c4 0 7 2 9 6s5 7 12 7h26c8 0 13-4 13-12v-6c0 8-5 11-13 11h-26c-7 0-10-3-12-7s-5-6-9-6H82c-4 0-7 2-9 6s-5 7-12 7H35c-8 0-13-3-13-11z" fill="#152238" opacity=".24"/></g></svg>';
  return t.firstChild;
}
/* The outline of a phone that isn't there yet, the same size as the others. */
function phoneGhost(){
  var t=mk("div");
  t.innerHTML='<svg class="set" viewBox="0 0 200 168" aria-hidden="true"><g fill="none" stroke="#4f6d82" stroke-width="3" stroke-dasharray="7 7" stroke-linecap="round"><path d="'+PHONE_BODY+'"/><path fill="#cfe3ef" d="'+PHONE_TOP+'"/></g><path d="M100 84v44M78 106h44" fill="none" stroke="#4f6d82" stroke-width="7" stroke-linecap="round"/></svg>';
  return t.firstChild;
}
/* Every phone the box knows: saved by name, connected now, or carrying a setting. Keyed by extension. */
function phoneIndex(){
  var d=sig.status.peek()||{},m=Object.create(null);
  const at=n=>{
    n=String(n);
    if(!m[n])m[n]={ext:n,name:"",color:Math.abs(parseInt(n,10)||0)%6,reg:false,addr:"",dnd:false,vm:false,password:false,secured:false,outside:true,fwd:{always:"",busy:"",noanswer:"",timeout:""},st:"",peer:"",caller:false,parked:""};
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
  return p.st==="Connected"||p.st==="Invited"||p.st==="Held";
}
function phoneLine(p,m){
  if(p.parked)return ["live","On hold at "+p.parked];
  if(p.st==="Connected")return ["live","Talking to "+nameOf(p.peer,m)];
  if(p.st==="Held")return ["live","On hold"];
  if(p.st==="Invited")return ["live",p.caller?"Calling "+nameOf(p.peer,m):"Ringing…"];
  if(!p.reg)return ["off","Not connected"];
  if(p.dnd)return ["","Do not disturb"];
  if(p.fwd.always)return ["","Sent to "+nameOf(p.fwd.always,m)];
  return ["","Dial "+p.ext];
}
var CALL_ON=/^(Connected|Invited|Held)$/;
function shelfTitle(list,d,m){
  var calls=(d.sessions||[]).filter(s=>CALL_ON.test(s.state));
  if(calls.length>1)return calls.length+" calls right now";
  if(calls.length)return nameOf(calls[0].caller,m)+(calls[0].state==="Invited"?" is calling ":" is talking to ")+nameOf(calls[0].callee,m);
  if(!list.length)return "Let’s add your first phone";
  var on=list.filter(p=>p.reg).length;
  if(!on)return list.length===1?phoneName(list[0])+" isn’t connected yet":"None of your phones are connected";
  if(list.length===1)return "One phone down. Add another and call it.";
  return "All quiet";
}
var shelfKey="",shelfNew="";
function renderBoard(d){
  var hidden=d.rosterVisible===false||!canWrite(),m=phoneIndex(),list=hidden?[]:phoneList();
  var title=!sig.online.peek()?"Can’t see your phones right now":hidden?"Welcome back":shelfTitle(list,d,m);
  setText($("shelf-title"),title);
  setText($("shelf-say"),title);
  $("shelf-login").hidden=!hidden;
  $("shelf").hidden=hidden;
  setText($("shelf-hint"),!sig.online.peek()?"This is how they were before.":hidden?String(d.clientCount||0)+(d.clientCount===1?' phone':' phones')+' connected right now. Log in to see and change them.':!list.length?"":list.some(p=>p.reg)?"Tap a phone to change it.":"Tap it to finish setting it up.");
  var key=JSON.stringify([hidden,list.map(p=>[p.ext,p.name,p.color,phoneLine(p,m),inCall(p),p.caller]),(d.sessions||[]).map(s=>[s.caller,s.callee,s.state])]);
  if(key===shelfKey)return;
  shelfKey=key;
  /* The phones are rebuilt: put the keyboard back where it was. */
  var shelf=$("shelf"),act=document.activeElement,keep=shelf.contains(act)?act.getAttribute("data-ext")||"add":"";
  shelf.querySelectorAll(".ph").forEach(e=>e.remove());
  list.forEach(p=>{
    var l=phoneLine(p,m),ringing=p.st==="Invited"&&!p.caller;
    /* With one call the headline already says who is talking to whom. */
    if(p.st==="Connected"&&!p.parked&&m[p.peer]&&(d.sessions||[]).length===1)l=["live","Talking"];
    $("cord").before(dom("button",{class:"ph "+l[0]+(ringing?" shake":"")+(p.ext===shelfNew?" new":""),"data-ext":p.ext,"data-go":"phone/"+encodeURIComponent(p.ext)},phoneSvg(p.color,inCall(p)&&!ringing),dom("strong",{text:phoneName(p)}),dom("span",{text:l[1]})));
  });
  shelfNew="";
  var plus=dom("button",{class:"ph","data-go":"add"},phoneGhost(),dom("strong",{text:"Add a phone"}));
  $("cord").before(plus);
  if(keep){
    var back=[].find.call(shelf.querySelectorAll(".ph"),e=>(e.getAttribute("data-ext")||"add")===keep);
    (back||plus).focus();
  }
  drawCords();
}
/* A curly cord along a line of points. */
function cordPath(P){
  var at=[0],i,d="";
  for(i=1;i<P.length;i++)at.push(at[i-1]+Math.hypot(P[i][0]-P[i-1][0],P[i][1]-P[i-1][1]));
  var len=at[at.length-1],n=Math.max(4,Math.round(len/11)),steps=n*14,k=1;
  for(i=0;i<=steps;i++){
    var u=i/steps,r=u*n*2*Math.PI,f=Math.min(1,u*8,(1-u)*8);
    while(k<P.length-1&&at[k]<u*len)k++;
    var t=(u*len-at[k-1])/(at[k]-at[k-1]||1);
    d+=(i?"L":"M")+(P[k-1][0]+(P[k][0]-P[k-1][0])*t-8*f*Math.sin(r)).toFixed(1)+" "+(P[k-1][1]+(P[k][1]-P[k-1][1])*t+8*f*(Math.cos(r)-1)).toFixed(1);
  }
  return d;
}
/* Neighbors get a cord that sags between them. For any other pair it runs through the gaps between the phones, so it
   never covers a name. Decoration: the words on the page say the same. */
function drawCords(){
  var svg=$("cord"),d=sig.status.peek(),shelf=$("shelf"),cells=[].slice.call(shelf.querySelectorAll(".ph")),far=0;
  svg.textContent="";
  if(!d||!cells.length||shelf.hidden||$("sec-phones").hidden)return;
  var box=svg.getBoundingClientRect(),css=getComputedStyle(shelf),gapY=parseFloat(css.rowGap)||0,first=cells[0].getBoundingClientRect();
  var pitch=first.width+(parseFloat(css.columnGap)||0),last=Math.max(1,Math.round(box.width/pitch))-1;
  const spot=ext=>{
    var e=cells.find(x=>x.getAttribute("data-ext")===String(ext));
    if(!e)return null;
    var c=e.getBoundingClientRect(),r=e.querySelector("svg").getBoundingClientRect();
    return {x:r.left-box.left+r.width/2,y:r.top-box.top+r.height*.16,w:r.width*.42,top:c.top-box.top,col:Math.round((c.left-first.left)/pitch)};
  };
  (d.sessions||[]).forEach(s=>{
    var a=spot(s.caller),b=spot(s.callee),P,t;
    if(!a||!b||s.caller===s.callee||!CALL_ON.test(s.state))return;
    if(a.top-b.top>4||(Math.abs(a.top-b.top)<=4&&a.col>b.col)){t=a;a=b;b=t;}
    var row=Math.abs(a.top-b.top)<=4;
    if(row&&b.col-a.col===1){
      var x0=a.x+a.w,x1=b.x-b.w,sag=Math.min(46,(x1-x0)*.28);
      P=[0,.15,.3,.5,.7,.85,1].map(u=>[x0+(x1-x0)*u,a.y+sag*4*u*(1-u)]);
    }else{
      var off=12*far++,lane=b.top-gapY/2+8+off%24,dir=b.col>a.col?1:b.col<a.col?-1:a.col===last&&last?-1:1,g=a.x+dir*pitch/2+off%24;
      if(row)P=[[a.x+a.w,a.y],[g,lane],[b.x-pitch/2,lane],[b.x-b.w,b.y]];
      else if(a.col===b.col)P=[[a.x+dir*a.w,a.y],[g,a.y+6],[g,b.y+6],[b.x+dir*b.w,b.y]];
      else P=[[a.x+dir*a.w,a.y],[g,a.y+6],[g,lane],[b.x-dir*pitch/2,lane],[b.x-dir*pitch/2,b.y+6],[b.x-dir*b.w,b.y]];
    }
    var p=document.createElementNS("http://www.w3.org/2000/svg","path");
    p.setAttribute("d",cordPath(P));
    svg.append(p);
  });
}
/* The box keeps 32 bytes of a name, and one letter can take up to four. */
function nameFits(name){
  return new TextEncoder().encode(name).length<=32;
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
  sig.book.get();sig.admin.get();sig.online.get();
  if(d)renderBoard(d);
});
store.effect(()=>{if(sig.nav.get()==="phones")drawCords();});
/* A name given on another computer or on the box's own screen shows up here too. */
poll.register("/api/phones",15000,d=>{if(d)sig.book.set(d.phones||[]);},"phones");
$("setup-art").append(phoneSvg(0));
