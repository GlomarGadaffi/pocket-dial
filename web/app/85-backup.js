/* 85-backup: save the settings to a file and bring them back.
   Routes: GET and POST /api/config/export, POST /api/config/import. Helpers mnt*: 84-updates.js. */
var MNT_BODY_CAP=16384;
function mntList(a){
return Array.isArray(a)&&a.length?a.map(x=>typeof x==="string"?x:JSON.stringify(x)).join(", "):"none";
}
function mntSaveJson(obj,name){
mntSaveBlob(new Blob([JSON.stringify(obj,null,2)],{type:"application/json"}),name);
}
function mntExport(){
if(!needLogin("mnt-exp-msg"))return;
var pw=$("mnt-exp-pw").value;
if(!pw)return getJson("/api/config/export").then(d=>{
mntSaveJson(d,"pocketdial-config.json");
setMsg("mnt-exp-msg","Saved to your downloads. Passwords are not in it.","ok");
}).catch(mntCatch("mnt-exp-msg","Not saved"));
if(mntBlocked("mnt-exp-msg",true))return;
if(pw.length<12)return setMsg("mnt-exp-msg","Use 12 or more characters for the file’s password.","");
post("/api/config/export",{password:pw}).then(d=>{
$("mnt-exp-pw").value="";
mntSaveJson(d,"pocketdial-config-encrypted.json");
setMsg("mnt-exp-msg","Saved to your downloads, with your passwords locked inside. You need the file’s password to use them.","ok");
}).catch(mntCatch("mnt-exp-msg","Not saved"));
}
function mntImportWipe(){
$("mnt-imp-pw").value="";
$("mnt-imp-file").value="";
}
function mntImport(){
if(!needLogin("mnt-imp-msg"))return;
var pw=$("mnt-imp-pw").value;
if(pw&&!(canWrite()&&isOwner()))return mntNeed("mnt-imp-msg",true);
var file=mntPick("mnt-imp-file");
if(!file)return setMsg("mnt-imp-msg","Pick a backup file first.","");
file.text().then(text=>{
var body={blob:text,confirm:"REPLACE"};
if(pw)body.password=pw;
var size=formBody(body).length;
if(size>MNT_BODY_CAP)return setMsg("mnt-imp-msg","That file is too big: "+fmtBytes(size)+", and the box takes 16 KB at most.","");
ui.arm($("mnt-imp-btn"),"Bring it back",()=>{
post("/api/config/import",body).then(d=>{
mntImportWipe();
setMsg("mnt-imp-msg","Brought back: "+mntList(d.applied)+". Left out: "+mntList(d.skipped)+".","ok");
}).catch(e=>{
mntImportWipe();
mntFail("mnt-imp-msg","Could not bring it back",e);
});
});
}).catch(mntCatch("mnt-imp-msg","Could not bring it back"));
}
$("mnt-exp-btn").addEventListener("click",mntExport);
$("mnt-imp-btn").addEventListener("click",mntImport);
