/* 86-wifi: Wi-Fi scan and connect, Standalone AP switch, hold setup mode. Guarded by
   POCKETDIAL_HAS_WIFI in manifest.txt: builds without a radio leave this file out, so nothing
   in 82-wireless.js may name anything defined here. Its markup is sections/86-wifi.html,
   inserted at <div id="wifi-slot"> in the Wi-Fi section.
   Uses mntFail (84-updates.js) and needLogin (27-settings.js). From core: $, mk, setMsg, getJson, post, canWrite, ui. */

var mntWifiSelected="";

function mntBars(rssi){
  if(!isFinite(rssi))return "";
  return rssi>-60?"Strong":rssi>-75?"OK":"Weak";
}
/* ---- network: Wi-Fi scan, Standalone AP, setup mode ---- */
function mntScanWifi(){
  setMsg("mnt-scan-msg","Looking…","");
  getJson("/api/wifi/scan").then(d=>{
    var nets=Array.isArray(d.networks)?d.networks:[];
    renderWifi(nets);
    var n=nets.length;
    setMsg("mnt-scan-msg","Found "+n+(n===1?" network":" networks")+(d.note?". "+String(d.note):"."),"ok");
  }).catch(e=>{mntFail("mnt-scan-msg","Could not look",e);});
}
/* Each network is a button row. Choosing one opens the password form below the list. */
function renderWifi(nets){
  var list=$("mnt-wifi-list");list.textContent="";
  if(!nets.length){
    var p=mk("p");p.className="hint";p.textContent="No networks found.";list.appendChild(p);return;
  }
  nets.forEach(n=>{
    var ssid=String(n.ssid==null?"":n.ssid);
    var rssi=n.rssi==null||n.rssi===""?NaN:Number(n.rssi);
    var enc=n.encryption?String(n.encryption):"open";
    var row=document.createElement("button");row.type="button";row.className="wifi-net";
    row.addEventListener("click",()=>{mntSelectWifi(ssid);});
    var s=mk("span");s.textContent=ssid||"(hidden network)";
    var m=mk("span");m.className="m";
    m.textContent=mntBars(rssi)+(enc==="open"?", no password":"");
    row.appendChild(s);row.appendChild(m);list.appendChild(row);
  });
}
function mntSelectWifi(ssid){
  mntWifiSelected=ssid;
  $("mnt-wifi-ssid").textContent=ssid||"(hidden network)";
  $("mnt-wifi-pw").value="";
  $("mnt-wifi-connect").hidden=false;
  $("mnt-wifi-pw").focus();
}
function mntWifiCancel(){
  mntWifiSelected="";
  $("mnt-wifi-pw").value="";
  $("mnt-wifi-connect").hidden=true;
}
function mntWifiConnect(){
  if(!needLogin("mnt-wifi-msg"))return;
  if(!mntWifiSelected){setMsg("mnt-wifi-msg","Choose a network first.","");return;}
  var ssid=mntWifiSelected;
  var pw=$("mnt-wifi-pw").value;
  setMsg("mnt-wifi-msg","Joining "+ssid+"…","");
  post("/api/wifi/connect",{ssid:ssid,password:pw}).then(d=>{
    $("mnt-wifi-pw").value="";
    setMsg("mnt-wifi-msg",d.message||"Connect request sent.","ok");
  }).catch(e=>{
    $("mnt-wifi-pw").value="";
    mntFail("mnt-wifi-msg","Could not join",e);
  });
}
/* Standalone AP reboots the board (the text above says so), so it takes two presses. */
function startApMode(){
  if(!needLogin("mnt-net-msg"))return;
  ui.arm($("mnt-ap-btn"),"Use its own Wi-Fi",()=>{
    setMsg("mnt-net-msg","Switching…","");
    post("/api/wifi/mode_ap","").then(d=>{
      setMsg("mnt-net-msg",d.message||"Done. The box is restarting.","ok");
    }).catch(e=>{mntFail("mnt-net-msg","Could not switch",e);});
  });
}
function holdConfigMode(){
  if(!needLogin("mnt-net-msg"))return;
  post("/api/configuring","").then(d=>{
    var m=d.message||"OK. The box waits for you.";
    setMsg("mnt-net-msg",m,"ok");
    ui.toast(m,"ok");
  }).catch(e=>{mntFail("mnt-net-msg","Could not do that",e);});
}

function mntWifiBind(){
  [["scan-btn",mntScanWifi],["wifi-connect-btn",mntWifiConnect],["wifi-cancel-btn",mntWifiCancel],
   ["ap-btn",startApMode],["cfg-btn",holdConfigMode]
  ].forEach(p=>{$("mnt-"+p[0]).addEventListener("click",p[1]);});
}

mntWifiBind();
