/* 95-reset: erase everything. Route: POST /api/factory-reset (owner). Helpers mnt*: 84-updates.js.
   The list of what goes is written by the function itself, which a test pins: the first call, at load, only shows
   it. Every later call is a press: ERASE typed, then two presses. */
var mntResetWhyShown=false;
function factoryReset(){
var why="This erases: the admin login and DTMF PIN, device settings (AP password, registrar mode), carrier trunk and Telephony API credentials, email and Google service secrets, every extension's SIP password, call forwards, the E911 notify list, DID mappings, call history (including the SD archive), voicemail, the stored crash dump and saved Wi-Fi. Settings from the install-time seed are re-applied. The box then restarts. This cannot be undone.";
if(!mntResetWhyShown){mntResetWhyShown=true;$("mnt-reset-why").textContent=why;return;}
if(mntBlocked("mnt-reset-msg",true))return;
var field=$("mnt-reset-confirm");
if(field.value!=="ERASE")return setMsg("mnt-reset-msg","Type ERASE above first.","");
ui.arm($("mnt-reset-btn"),"Erase everything",()=>{
setMsg("mnt-reset-msg","Erasing…","");
post("/api/factory-reset","confirm=ERASE").then(d=>{
field.value="";
var m=d.message||"Rebooting…";
setMsg("mnt-reset-msg",m,"");
ui.toast(m,"");
}).catch(e=>{
field.value="";
mntFail("mnt-reset-msg","Could not erase",e);
});
});
}
$("mnt-reset-btn").addEventListener("click",factoryReset);
factoryReset();
