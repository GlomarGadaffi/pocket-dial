/* 82-wireless: the box's own Wi-Fi: its password. Joining another network is 86-wifi.js.
   Routes: GET and POST /api/ap-security. */
var secApSecure=false;

/* The PSK comes back in clear. It is shown masked; the reveal button only changes the field type. */
function renderApSecurity(d){
  if(typeof d.secure!=="undefined"){
    secApSecure=!!d.secure;
    $("ap-secure").checked=secApSecure;
    $("ap-mode").textContent=secApSecure?"Locked":"Open";
    $("ap-mode").className="val "+(secApSecure?"live":"bad");
  }
  if(typeof d.psk!=="undefined")$("ap-psk").value=d.psk||"";
  secApLabel();
}

/* Locking makes every phone on this Wi-Fi join again, so that save takes two presses. */
function secApLabel(){
  var b=$("ap-save"),on=$("ap-secure").checked&&!secApSecure;
  ui.disarm(b);
  b.textContent=on?"Lock the Wi-Fi":"Save";
  b.className=on?"btn":"btn btn-primary";
}

function fetchApSecurity(){
  getJson("/api/ap-security")
  .then(d=>{renderApSecurity(d);})
  .catch(e=>{setMsg("ap-msg","Could not read the Wi-Fi settings ("+e.message+").",msgCls(e));});
}

function secTogglePsk(){
  var f=$("ap-psk"),b=$("ap-psk-reveal"),reveal=f.type==="password";
  f.type=reveal?"text":"password";
  b.textContent=reveal?"Hide":"Show";
  b.setAttribute("aria-pressed",reveal?"true":"false");
}

function saveApSecurity(){
  if(!needLogin("ap-msg"))return;
  var psk=$("ap-psk").value,on=$("ap-secure").checked;
  if(psk.length<8||psk.length>63){setMsg("ap-msg","The Wi-Fi password has to be 8 to 63 characters.","");return;}
  var send=()=>{
    post("/api/ap-security",{secure:on?"1":"0",psk:psk}).then(d=>{
      renderApSecurity(d);
      setMsg("ap-msg","Saved. It starts the next time the box turns its Wi-Fi on.","ok");
    }).catch(fm("ap-msg"));
  };
  if(on&&!secApSecure)ui.arm($("ap-save"),"Lock the Wi-Fi",send);else send();
}

/* A new passphrase locks out every phone that has not re-joined, so it takes two presses. */
function regenApPsk(){
  if(!needLogin("ap-msg"))return;
  ui.arm($("ap-regen"),"Make a new password",()=>{
    post("/api/ap-security",{regenerate:"1"}).then(d=>{
      renderApSecurity(d);
      setMsg("ap-msg","Done. Write it down now: press Show to see it.","ok");
    }).catch(fm("ap-msg"));
  });
}
$("ap-secure").addEventListener("change",secApLabel);

/* #167: the board states whether it has a radio. The AP section is hidden when
   /api/status reports wifiCapable false. An ABSENT wifiCapable (older firmware) shows it,
   so the page never infers "no radio" from an empty scan. */
function applyApCapable(d){
  var s=$("ap-security-section");
  if(!s||!d||typeof d.wifiCapable==="undefined")return;
  s.style.display=d.wifiCapable?"":"none";
}

store.effect(()=>{
  sig.admin.get();
  $("ap-security-section").hidden=!canWrite();
  if(sig.nav.get()==="wireless"&&canWrite())fetchApSecurity();
});
store.effect(()=>{
  var d=sig.status.get();
  if(d)applyApCapable(d);
});
