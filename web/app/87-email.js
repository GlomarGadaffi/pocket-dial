/* 87-email: the mail account alerts are sent from. Routes: GET and POST /api/email, POST /api/email/test.
   Helpers mnt*: 84-updates.js. */
var mntEmailLoaded=false;
function mntStored(id,on){
setSt($(id),on?"One is saved.":"None saved.");
}
/* POST overwrites host, user, from, to and gsaEmail, so every field is sent,
   and the form reloads from the device before Save turns on. */
function mntLoadEmail(){
return getJson("/api/email").then(d=>{
$("mnt-mail-host").value=d.host||"";
$("mnt-mail-port").value=d.port==null?"":String(d.port);
$("mnt-mail-mode").value=d.mode||"starttls";
$("mnt-mail-auth").value=d.auth||"none";
$("mnt-mail-user").value=d.user||"";
$("mnt-mail-from").value=d.from||"";
$("mnt-mail-to").value=d.to||"";
$("mnt-mail-gsa").value=d.gsaEmail||"";
$("mnt-mail-insecure").checked=!!d.insecure;
$("mnt-mail-pass").value="";
$("mnt-mail-gsakey").value="";
$("mnt-mail-capem").value="";
mntStored("mnt-mail-pass-state",d.hasPassword);
mntStored("mnt-mail-gsakey-state",d.hasGsaKey);
mntStored("mnt-mail-capem-state",d.hasCaPem);
mntEmailLoaded=true;
$("mnt-mail-save").setAttribute("aria-disabled","false");
setMsg("mnt-mail-load-msg","");
}).catch(e=>{
mntEmailLoaded=false;
$("mnt-mail-save").setAttribute("aria-disabled","true");
setMsg("mnt-mail-load-msg","Could not read the email settings: "+mntErr(e)+". Save stays off until they load.",msgCls(e));
});
}
function mntEmailSave(){
if(!needLogin("mnt-mail-msg"))return;
if(!mntEmailLoaded)return setMsg("mnt-mail-msg","The email settings have not loaded yet.","");
var body={
host:$("mnt-mail-host").value.trim(),
port:$("mnt-mail-port").value.trim(),
mode:$("mnt-mail-mode").value,
auth:$("mnt-mail-auth").value,
user:$("mnt-mail-user").value.trim(),
from:$("mnt-mail-from").value.trim(),
to:$("mnt-mail-to").value.trim(),
gsaEmail:$("mnt-mail-gsa").value.trim(),
insecure:$("mnt-mail-insecure").checked?"1":"0"
};
var pass=$("mnt-mail-pass").value,gsaKey=$("mnt-mail-gsakey").value,caPem=$("mnt-mail-capem").value;
if(pass)body.pass=pass;
if(gsaKey)body.gsaKey=gsaKey;
if(caPem)body.caPem=caPem;
post("/api/email",body).then(()=>{
setMsg("mnt-mail-msg","Saved.","ok");
return mntLoadEmail();
}).catch(mntCatch("mnt-mail-msg","Not saved"));
}
function mntEmailTest(){
if(!needLogin("mnt-mail-test-msg"))return;
var to=$("mnt-mail-testto").value.trim();
setMsg("mnt-mail-test-msg","Sending…","");
post("/api/email/test",to?{to:to}:{}).then(d=>{
if(d.ok)setMsg("mnt-mail-test-msg","Sent. Check the inbox.","ok");
else setMsg("mnt-mail-test-msg","It didn’t work: "+mntText(d.error)+(d.smtpReplyCode?" (SMTP reply "+d.smtpReplyCode+")":""),"err");
}).catch(mntCatch("mnt-mail-test-msg","It didn’t work"));
}
$("mnt-mail-gmail").addEventListener("click",()=>{
if(!needLogin("mnt-mail-gmail-msg"))return;
$("mnt-mail-host").value="smtp.gmail.com";
$("mnt-mail-port").value="465";
$("mnt-mail-mode").value="tls";
$("mnt-mail-auth").value="plain";
setMsg("mnt-mail-gmail-msg","Filled in the server for you. The username is your Gmail address. The password is a 16-letter app password: make one at myaccount.google.com/apppasswords (it needs 2-Step Verification). Your normal password won’t work.","");
});
$("mnt-mail-save").addEventListener("click",mntEmailSave);
$("mnt-mail-test-btn").addEventListener("click",mntEmailTest);
store.effect(()=>{
sig.admin.get();
if(sig.nav.get()==="email"&&canWrite())mntLoadEmail();
});
