/* 25-calls: calls going on now and the call log, with phone names. Reads sig.status, sig.cdr and sig.book. */
var CALL_WORDS={busy:"Busy",cancelled:"Hung up before anyone answered",unavailable:"Not connected",failed:"Didn’t go through"};
var callsKey="";

function talkTime(sec){
  sec=Math.max(0,Math.round(Number(sec)||0));
  if(sec<60)return sec+(sec===1?" second":" seconds");
  var m=Math.round(sec/60);
  if(m<60)return m+(m===1?" minute":" minutes");
  return Math.floor(m/60)+" h "+m%60+" min";
}
function callWhen(ageSec){
  var t=new Date(Date.now()-(Number(ageSec)||0)*1000),now=new Date(),y=new Date(now-864e5);
  var clock=t.toLocaleTimeString([],{hour:"numeric",minute:"2-digit"});
  if(t.toDateString()===now.toDateString())return clock;
  if(t.toDateString()===y.toDateString())return "Yesterday, "+clock;
  return t.toLocaleDateString([],{month:"short",day:"numeric"})+", "+clock;
}
function callLine(m,ext,title,sub,val,live){
  var p=m[ext],dot=p?phoneSvg(p.color,live):dom("i",{class:"dot"});
  return dom("div",{class:"line",role:"listitem"},dot,dom("span",{style:"flex:1;min-width:0"},dom("strong",{text:title}),dom("small",{text:sub})),dom("span",{class:"val"+(live?" live":""),text:val}));
}
function callsRender(){
  var d=sig.status.get(),c=sig.cdr.get(),m;
  sig.book.get();
  if(!d||$("sec-calls").hidden)return;
  m=phoneIndex();
  var live=(d.sessions||[]).map(s=>[s.caller,nameOf(s.caller,m)+(s.state==="Invited"?" is calling ":" and ")+nameOf(s.callee,m),s.state==="Connected"?"Talking":s.state==="Invited"?"Ringing":s.state==="Held"?"On hold":"",String(s.duration||"")]);
  /* The running time is written on its own, so the list is not rebuilt under a reader. */
  (d.parkedCalls||[]).forEach(p=>{live.push([p.parkedExt,nameOf(p.parkedExt,m)+" is on the hold shelf",nameOf(p.parker,m)+" put it there. Dial "+p.orbit+" from any phone to pick it up.",fmtClock(p.secondsParked)]);});
  var key=JSON.stringify([live.map(l=>l.slice(0,3)),c,Object.keys(m).map(k=>[k,m[k].name,m[k].color]),Math.floor(Date.now()/6e4)]);
  if(key===callsKey){
    live.forEach((l,i)=>{var r=$("calls-now").children[i];if(r)setText(r.querySelector(".val"),l[3]);});
    return;
  }
  callsKey=key;
  $("calls-now-box").hidden=$("calls-then").hidden=!live.length;
  var now=$("calls-now"),list=$("calls-list");
  now.textContent=list.textContent="";
  list.setAttribute("role",c.auth&&(c.recs||[]).length?"list":"none");
  live.forEach(l=>{now.append(callLine(m,l[0],l[1],l[2],l[3],true));});
  if(!c.auth){
    list.append(dom("p",{text:c.msg||"Log in to view the call log"}),dom("button",{class:"btn btn-primary",text:"Log in",onclick:()=>openLogin("")}));
    return;
  }
  setMsg("calls-msg",c.msg||"",c.msg?"err":"");
  (c.recs||[]).forEach(r=>{
    var how=String(r.result||"").toLowerCase();
    list.append(callLine(m,r.caller,nameOf(r.caller,m)+" called "+nameOf(r.callee,m),callWhen(r.ageSec)+" \u00b7 "+(how==="answered"?"Talked for "+talkTime(r.duration):CALL_WORDS[how]||String(r.result||"")),""));
  });
  if(!list.children.length)list.append(dom("p",{text:"Nothing yet. Calls show up here once two phones have talked."}));
}
store.effect(()=>{sig.nav.get();sig.admin.get();callsRender();});
