/* 28-emergency: the 911 page. Its steps show the live route, never a claim that 911 works.
   Routes: GET and PUT /api/e911-config. */
/* Who the box has on its list. null: not read. */
var e911Kept=null;
function fillE911(d){
  if(!d)return;
  if(d.notifyExts!==undefined)e911Kept=String(d.notifyExts).split(/[\s,]+/).filter(Boolean);
  if(d.notifyExts!==undefined)$("e911-exts").value=d.notifyExts;
  if(d.callback!==undefined)$("e911-callback").value=d.callback;
  if(d.location!==undefined)$("e911-location").value=d.location;
  phoneChips($("e911-pick"),$("e911-exts"));
}

/* Save stays off until a load succeeds: saving blank fields would erase the notify list. */
function fetchE911(){
  fetch("/api/e911-config",{credentials:"same-origin"}).then(r=>{
    if(r.status===401)throw new Error("log in again");
    return rj(r);
  }).then(d=>{
    fillE911(d);
    renderEmergency(sig.status.peek());
    $("e911-save").disabled=false;
    setMsg("e911-msg","","");
  })
  .catch(e=>{
    $("e911-save").disabled=true;
    setMsg("e911-msg","Could not load these ("+e.message+"). Save is off until they load.",msgCls(e));
  });
}

/* The server echoes what it kept (list truncated, bad field dropped), so show that. */
function saveE911(){
  if(!needLogin("e911-msg"))return;
  put("/api/e911-config",{notifyExts:$("e911-exts").value.trim(),callback:$("e911-callback").value.trim(),location:$("e911-location").value.trim()})
  .then(d=>{
    fillE911(d);
    setMsg("e911-msg","Saved.","ok");
    fetchStatus();
  })
  .catch(fm("e911-msg",""));
}

$("e911-exts").addEventListener("change",()=>{phoneChips($("e911-pick"),$("e911-exts"));});
function renderEmergency(d){
  if(!d)return;
  var set=d.emergencyRoute==="anchor";
  $("sos-none").hidden=set;
  $("sos-title").textContent=set?"911 calls":"Make 911 work";
  $("sos-route").textContent=set&&d.anchorConnected===false?"The box has no link to 3CX right now, so 911 may not work from these phones. Use a cell phone.":set?"A line is set. Only a 933 test shows it really works.":d.emergencyRoute===undefined?"The phone part isn’t running, so this can’t be checked.":"Not done. 911 and 933 are refused until it is.";
  /* A phone that is on the list but not connected gets nothing. */
  var m=phoneIndex(),on=(e911Kept||[]).filter(n=>m[n]&&m[n].reg).map(n=>phoneName(m[n]));
  $("sos-told").textContent=!d.e911Configured?"Not done. Nobody here is told.":on.length?"Set. These get an alert: "+on.join(", ")+".":e911Kept?"Nobody on your list is connected right now, so nobody would be told.":"Someone is chosen. Log in to see who.";
}
store.effect(()=>{renderEmergency(sig.status.get());});
store.effect(()=>{
  sig.admin.get();
  $("sos-form").hidden=!canWrite();
  if(sig.nav.get()==="emergency"&&canWrite())fetchE911();
});
