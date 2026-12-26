/* 27-settings: the list of settings with their current value, and what "healthy" means.
   Reads sig.status, sig.ota, sig.online, plus GET /api/registrar and, on a Wi-Fi box, GET /api/ap-security
   (secure only; the passphrase in that reply is never kept) when the page opens. */
var setExtra={mode:"",ap:undefined};

/* True when changes are allowed. Otherwise says why next to the control. */
function needLogin(msgId){
  if(canWrite())return true;
  setMsg(msgId,adminState.needsSetup?"Choose a password first.":"Log in to change this.","");
  return false;
}
/* Everything off-normal, one plain sentence each. Empty means nothing the box reports is wrong. */
function healthNow(){
  var d=sig.status.get(),o=sig.ota.get(),out=[];
  if(!sig.online.get())return ["The box isn’t answering."];
  if(!d)return out;
  if(!adminState.needsSetup&&d.emergencyRoute===undefined)out.push("The phone part isn’t running. No call works, including 911.");
  if(d.anchorConnected===false)out.push(linkDownText(d));
  if(d.resetReason!=="n/a"&&typeof d.largestFreeBlockInternal==="number"&&d.largestFreeBlockInternal<16384)out.push("Memory is running low. Restart the box when nobody is on a call.");
  if(d.l2Tx&&d.l2Tx.poolAvailable===0&&(d.l2Tx.poolAllocations||0)>0)out.push("Every sound buffer is in use. New calls may have no sound.");
  if(/_WDT$|PANIC/.test(d.resetReason||""))out.push("The box restarted itself after a fault ("+d.resetReason+").");
  if((d.cdrPersistFailures||0)+(d.cdrLoadFailures||0)>0)out.push("The call log could not be saved.");
  var no=["msgPoolRefusals","vpeerPoolRefusals","rtpTxPoolRefused","rtpTxPoolRetired","droppedNoPool","repliesRefused","trunkRefusedDialogByes","httpStatusRefusals","httpPerSourceRefusals"].filter(k=>d[k]>0).map(k=>k+" "+d[k]);
  if(d.l2Tx&&d.l2Tx.poolExhaustions>0)no.push("poolExhaustions "+d.l2Tx.poolExhaustions);
  if(no.length)out.push("The box was too busy at times and turned something away ("+no.join(", ")+").");
  if(o&&o.pendingVerify===true)out.push("New software is on trial. The box goes back to the old one if it fails.");
  return out;
}
function setVal(id,txt,cls){
  var e=$(id);
  if(!e)return;
  e.textContent=txt;
  e.className="val"+(cls?" "+cls:"");
}
function setRender(){
  var d=sig.status.get();
  sig.admin.get();
  if(!d)return;
  var route=d.emergencyRoute,bad=healthNow(),rules=(d.dialplan||[]).length,groups=(d.groups||[]).length;
  setVal("set-911",d.anchorConnected===false?"Not connected":route==="none"?"Not working":route==="anchor"?(d.e911Configured===false?"Nobody is told":"Line is set"):"Phones are off",route==="anchor"&&d.e911Configured!==false&&d.anchorConnected!==false?"":"bad");
  setVal("set-line",route!=="anchor"?"":d.anchorConnected===false?"Not connected":"Set up",d.anchorConnected===false?"bad":"");
  setVal("set-rules",canWrite()?rules?rules+(rules===1?" rule":" rules"):"None":"");
  setVal("set-groups",canWrite()&&groups?groups+(groups===1?" group":" groups"):"");
  setVal("set-version",String(d.version||"").split("-")[0]);
  setVal("set-health",bad.length?"Needs a look":"All good",bad.length?"bad":"");
  if($("set-wifi-line"))$("set-wifi-line").hidden=d.wifiCapable===false;
  setVal("set-wifi",setExtra.ap===undefined?"":setExtra.ap?"Locked":"Open",setExtra.ap===false?"bad":"");
  setVal("set-join",setExtra.mode==="learn"?"New phones welcome":setExtra.mode==="secure"?"Only with a password":"");
}
store.effect(setRender);
store.effect(()=>{
  var a=sig.admin.get();
  if(sig.nav.get()!=="settings"||!a.loggedIn||a.needsSetup)return;
  getJson("/api/registrar").then(r=>{setExtra.mode=r.mode||"";setRender();}).catch(()=>{});
  var d=sig.status.peek();
  if(d&&d.wifiCapable===false)return;
  getJson("/api/ap-security").then(r=>{setExtra.ap=typeof r.secure==="boolean"?r.secure:undefined;setRender();}).catch(()=>{setExtra.ap=undefined;setRender();});
});
