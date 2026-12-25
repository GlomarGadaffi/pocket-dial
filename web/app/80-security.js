/* 80-security: the password, the keypad PIN and the owner login. Log in, log out and first setup are core's.
   Routes: POST /api/admin/set-credential, POST /api/admin/set-owner-credential. */

/* Runs when Security is shown and when the session changes. Nothing is fetched before a session exists. */
function securityShown(){
  securityRender();
}

/* Shows exactly one of: log-in prompt or the admin view. First-time setup is core's view-setup. */
function securityRender(){
  var authed=canWrite();
  $("sec-login").hidden=authed;
  $("sec-admin").hidden=!authed;
  if(!authed)return;
  var role=String(adminState.role||"").toLowerCase();
  $("sec-role").textContent=role?"Logged in as "+(role==="owner"?"the owner.":"an admin."):"";
  if(!adminState.ownerProvisioned)$("sec-owner-state").textContent="There is no owner login yet.";
  else if(role==="owner")$("sec-owner-state").textContent="You are logged in as the owner.";
  else $("sec-owner-state").textContent="An owner login is set. Only the owner can change it.";
  var b=$("sec-owner-save");
  b.setAttribute("aria-disabled",isOwner()?"false":"true");
  /* Replacing an owner takes two presses. A first owner is a plain save. */
  ui.disarm(b);
  b.textContent=adminState.ownerProvisioned?"Replace the owner login":"Save owner login";
  b.className=adminState.ownerProvisioned?"btn":"btn btn-primary";
}

function securityChangeCredential(){
  if(!needLogin("sec-cred-msg"))return;
  var user=$("sec-cred-user").value.trim(),pass=$("sec-cred-pass").value;
  if(!user||pass.length<8){setMsg("sec-cred-msg","Fill in a username and a password of 8 or more characters.","");return;}
  post("/api/admin/set-credential",{username:user,password:pass}).then(()=>{
    $("sec-cred-pass").value="";
    setMsg("sec-cred-msg","Password changed.","ok");
  }).catch(fm("sec-cred-msg"));
}

function securityChangeDtmfPin(){
  if(!needLogin("sec-pin-msg"))return;
  var pin=$("sec-cred-pin").value;
  if(!/^\d{4,16}$/.test(pin)){setMsg("sec-pin-msg","The PIN has to be 4 to 16 digits.","");return;}
  post("/api/admin/set-credential",{dtmfPin:pin}).then(()=>{
    $("sec-cred-pin").value="";
    setMsg("sec-pin-msg","PIN saved.","ok");
  }).catch(fm("sec-pin-msg"));
}

/* The server allows a Sysop session to create the first owner. Once an owner exists,
   only an owner session may replace it. */
function securitySetOwner(){
  if(!needLogin("sec-owner-msg"))return;
  if(!isOwner()){setMsg("sec-owner-msg","Only the owner can change this.","");return;}
  var user=$("sec-owner-user").value.trim(),pass=$("sec-owner-pass").value;
  if(!user||!pass){setMsg("sec-owner-msg","Fill in both.","");return;}
  var send=()=>{
    post("/api/admin/set-owner-credential",{ownerUsername:user,ownerPassword:pass}).then(()=>{
      $("sec-owner-pass").value="";
      setMsg("sec-owner-msg","Owner login saved.","ok");
      return fetchAdminStatus();
    }).catch(fm("sec-owner-msg"));
  };
  if(adminState.ownerProvisioned)ui.arm($("sec-owner-save"),"Replace the owner login",send);else send();
}
store.effect(()=>{
  sig.admin.get();
  if(sig.nav.get()==="security")securityShown();
});
