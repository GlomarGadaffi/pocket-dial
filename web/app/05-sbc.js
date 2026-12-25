/* 05-sbc.js: SBC profile copy. Guarded "@only POCKETDIAL_PROFILE_SBC" in manifest.txt, so only an SBC build
   carries it (no host fallback). Runs right after core and before the sections. app.css hides forwarding and
   do-not-disturb under body.sbc: 3CX owns those. Defines no function or var: the unguarded page never names it. */
document.body.classList.add("sbc");
document.querySelector("nav b").textContent="Pocket-Dial SBC";
document.querySelector('.line[data-sec="trunks-numbers"] strong').textContent="3CX";
document.querySelector('.line[data-sec="trunks-numbers"] small').textContent="The phone system this box connects to";
document.querySelector("#sec-trunks-numbers h1").textContent="3CX";
document.querySelector('.line[data-sec="emergency"] small').textContent="911 goes out through 3CX once it is connected";
