/* 42-sip-trunk.js: the saved SIP trunk settings, read only (GET /api/trunk). Guarded "@if POCKETDIAL_HAS_TRUNK!=0"
   in manifest.txt: a build without trunk code has no /setup/trunk page to link to, so 40-trunks-numbers.js reaches
   it only through its typeof-guarded tnTrunkLoad() call. Its markup is sections/42-sip-trunk.html.
   Uses from 40-trunks-numbers.js: tnEl, tnGet, tnStatusEl, tnText. From core: $, canWrite. */
/* Called by tnLoad: loads the settings, or clears them when logged out. */
function tnTrunkLoad(){
  if(!canWrite()){$("tn-trunk-kv").textContent="";return;}
  tnGet("/api/trunk","tn-trunk-msg",tnRenderTrunk);
}
function tnKvRow(dl,label,valueEl){
  var row=tnEl("div",0,"kvrow");
  row.append(tnEl("dt",label),tnEl("dd",valueEl));
  dl.append(row);
}
function tnRenderTrunk(t){
  var dl=$("tn-trunk-kv");
  dl.textContent="";
  tnKvRow(dl,"Enabled",t.enabled?tnStatusEl("ok","·","On"):tnStatusEl("standby","·","Off"));
  [["Host",t.host],["Port",t.port?""+t.port:""],["Proxy",t.proxyHost?t.proxyHost+(t.proxyPort?":"+t.proxyPort:""):""],["From user",t.fromUser],["Caller ID",t.callerId],["Username",t.authUser]].forEach(p=>tnKvRow(dl,p[0],tnText(p[1]||"Not set")));
  tnKvRow(dl,"Password",t.hasPassword?tnStatusEl("ok","·","Stored"):tnStatusEl("standby","·","Not set"));
}
