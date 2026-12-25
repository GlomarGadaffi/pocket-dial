/* 60-call-handling: groups that ring together. Calls on the hold shelf are on the Calls page. Paging is 61-paging.js.
   Route: POST /api/group. Groups come from sig.status. */
var chPaint={groups:"",pick:""};

function chSecHidden(){
  var s=$("sec-call-handling");
  return !s||s.hidden;
}
function chModeLabel(m){
  if(m==="hunt")return "One after another";
  if(m==="ringall")return "All at once";
  return String(m||"");
}
function chHint(parent,text){
  var p=mk("p");
  p.className="hint";
  p.textContent=text;
  parent.appendChild(p);
}
/* Called with the /api/status object on every poll while this section is shown.
   Rebuilds only the read-only lists, and only when their data changed, so the
   buttons keep keyboard focus. Form inputs are never touched here. */
function renderCallHandling(d){
  if(!d||chSecHidden())return;
  var authed=canWrite();
  chRenderGroups(d.groups||[],authed);
  var pick=JSON.stringify([phoneList().map(p=>[p.ext,p.name]),authed]);
  if(pick!==chPaint.pick){chPaint.pick=pick;phoneChips($("ch-grp-pick"),$("ch-grp-members"));}
  if(typeof chPagingTick==="function")chPagingTick(authed);
}
function chRenderGroups(groups,authed){
  var key=JSON.stringify([groups,authed,sig.book.peek()]);
  if(key===chPaint.groups)return;
  chPaint.groups=key;
  var list=$("ch-groups-list");
  list.textContent="";
  if(!groups.length){
    chHint(list,authed?"No groups yet.":"Log in to see groups.");
    return;
  }
  groups.forEach(g=>{
    var btn=mk("button");
    btn.type="button";
    btn.className="btn";
    btn.textContent="Edit";
    btn.setAttribute("aria-label","Edit group "+g.extension);
    btn.onclick=()=>{chEditGroup(g);};
    var m=phoneIndex();
    list.appendChild(dom("div",{class:"line",role:"listitem"},dom("span",{},dom("strong",{text:g.extension}),dom("small",{text:String(g.members||"").split(",").filter(Boolean).map(x=>nameOf(x,m)).join(", ")||"Nobody"})),dom("span",{class:"val",text:chModeLabel(g.mode)}),btn));
  });
}
function chEditGroup(g){
  $("ch-grp-ext").value=g.extension||"";
  $("ch-grp-members").value=g.members||"";
  $("ch-grp-mode").value=g.mode==="hunt"?"hunt":"ringall";
  setMsg("ch-grp-msg","","");
  chGrpLabel();
  chPaint.pick="";
  renderCallHandling(sig.status.peek());
  $("ch-grp-ext").focus();
}
function chSaveGroup(){
  if(!needLogin("ch-grp-msg"))return;
  var ext=$("ch-grp-ext").value.trim();
  if(!ext){setMsg("ch-grp-msg","Give the group a number.","");return;}
  var members=$("ch-grp-members").value.trim();
  var mode=$("ch-grp-mode").value;
  var body="extension="+encodeURIComponent(ext)+"&members="+encodeURIComponent(members)+"&mode="+encodeURIComponent(mode);
  var send=()=>{
    return post("/api/group",body).then(()=>{
      setMsg("ch-grp-msg",members?("Group "+ext+" saved."):("Group "+ext+" deleted."),"ok");
    });
  };
  if(members)send().catch(fm("ch-grp-msg",""));
  else ui.arm($("ch-grp-save"),"Delete group",()=>{send().catch(fm("ch-grp-msg",""));});
}
/* No phones means Save deletes the group: the button says so and takes two presses. */
function chGrpLabel(){
  var b=$("ch-grp-save"),del=!!$("ch-grp-ext").value.trim()&&!$("ch-grp-members").value.trim();
  ui.disarm(b);
  b.textContent=del?"Delete group":"Save group";
  b.className=del?"btn":"btn btn-primary";
}
["members","ext"].forEach(k=>{$("ch-grp-"+k).addEventListener("input",chGrpLabel);});
$("ch-grp-members").addEventListener("change",()=>{phoneChips($("ch-grp-pick"),$("ch-grp-members"));});
chGrpLabel();
store.effect(()=>{
  sig.admin.get();
  var d=sig.status.get();
  if(sig.nav.get()==="call-handling")renderCallHandling(d);
});
