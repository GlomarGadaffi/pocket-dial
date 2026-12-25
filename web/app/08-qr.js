/* 08-qr: draws a setup link as a QR code. One size only: version 5 (37 by 37), error correction M, up to
   84 bytes of text, which is longer than any setup link. ISO/IEC 18004. */
var QR_N=37;
var QR_MASKS=[(x,y)=>(x+y)%2,(x,y)=>y%2,(x,y)=>x%3,(x,y)=>(x+y)%3,(x,y)=>((x/3|0)+(y/2|0))%2,(x,y)=>x*y%2+x*y%3,(x,y)=>(x*y%2+x*y%3)%2,(x,y)=>((x+y)%2+x*y%3)%2];

/* Two blocks of 43 data bytes, each followed by 24 check bytes, taken in turns. */
function qrCodewords(text){
  var b=[].slice.call(new TextEncoder().encode(text)),n=b.length;
  if(n>84)throw new Error("setup link too long");
  var d=[64|n>>4,(n&15)<<4|(b[0]||0)>>4];
  for(var i=0;i<n;i++)d[i+2]=(b[i]&15)<<4|(b[i+1]||0)>>4;
  for(var p=236;d.length<86;p^=253)d.push(p);
  var ex=[],lg=[];
  for(var v=1,k=0;k<255;k++){ex[k]=v;lg[v]=k;v=v<<1^(v>127?285:0);}
  var mul=(a,c)=>a&&c?ex[(lg[a]+lg[c])%255]:0;
  var g=[1];
  for(var r=0;r<24;r++){
    g.push(0);
    for(var j=g.length-1;j>0;j--)g[j]=g[j]^mul(g[j-1],ex[r]);
  }
  var blocks=[d.slice(0,43),d.slice(43)];
  var checks=blocks.map(bl=>{
    var rem=new Array(24).fill(0);
    bl.forEach(x=>{
      var f=x^rem.shift();
      rem.push(0);
      for(var q=0;q<24;q++)rem[q]^=mul(g[q+1],f);
    });
    return rem;
  });
  var out=[];
  [blocks,checks].forEach(set=>{set[0].forEach((x,at)=>{out.push(x,set[1][at]);});});
  return out;
}
/* fixed[y][x] is undefined where data goes. */
function qrFixed(mask){
  var m=[],N=QR_N,x,y;
  for(y=0;y<N;y++)m.push(new Array(N));
  for(x=0;x<N;x++)m[6][x]=m[x][6]=1-x%2;
  [[3,3],[N-4,3],[3,N-4]].forEach(c=>{
    for(var dy=-4;dy<5;dy++)for(var dx=-4;dx<5;dx++){
      var r=Math.max(Math.abs(dx),Math.abs(dy)),X=c[0]+dx,Y=c[1]+dy;
      if(X>=0&&Y>=0&&X<N&&Y<N)m[Y][X]=r===2||r===4?0:1;
    }
  });
  for(y=-2;y<3;y++)for(x=-2;x<3;x++)m[30+y][30+x]=Math.max(Math.abs(x),Math.abs(y))===1?0:1;
  var rem=mask;
  for(var i=0;i<10;i++)rem=rem<<1^(rem>>9)*1335;
  var f=(mask<<10|rem)^21522,bit=k=>f>>k&1;
  for(i=0;i<6;i++)m[i][8]=bit(i);
  m[7][8]=bit(6);m[8][8]=bit(7);m[8][7]=bit(8);
  for(i=9;i<15;i++)m[8][14-i]=bit(i);
  for(i=0;i<8;i++)m[8][N-1-i]=bit(i);
  for(i=8;i<15;i++)m[N-15+i][8]=bit(i);
  m[N-8][8]=1;
  return m;
}
function qrMatrix(cw,mask){
  var m=qrFixed(mask),f=QR_MASKS[mask],N=QR_N,at=0;
  for(var right=N-1;right>0;right-=2){
    if(right===6)right=5;
    for(var v=0;v<N;v++)for(var j=0;j<2;j++){
      var x=right-j,y=(right+1&2)?v:N-1-v;
      if(m[y][x]!==undefined)continue;
      m[y][x]=((cw[at>>3]||0)>>7-(at&7)&1)^(f(x,y)?0:1);
      at++;
    }
  }
  return m;
}
/* Long runs, solid 2 by 2 squares and an uneven mix are harder to scan: the mask with the fewest wins. */
function qrPenalty(m){
  var N=QR_N,p=0,dark=0;
  for(var y=0;y<N;y++)for(var x=0,h=0,w=0;x<N;x++){
    dark+=m[y][x];
    h=x&&m[y][x]===m[y][x-1]?h+1:1;
    w=x&&m[x][y]===m[x-1][y]?w+1:1;
    p+=(h===5?3:h>5?1:0)+(w===5?3:w>5?1:0);
    if(x&&y&&m[y][x]===m[y-1][x]&&m[y][x]===m[y][x-1]&&m[y][x]===m[y-1][x-1])p+=3;
  }
  return p+Math.floor(Math.abs(dark*20-N*N*10)/(N*N))*10;
}
/* Returns an <svg> with the four-module white border scanners need. */
function qrSvg(text,label){
  var cw=qrCodewords(text),best=null,low=Infinity;
  for(var k=0;k<8;k++){
    var m=qrMatrix(cw,k),p=qrPenalty(m);
    if(p<low){low=p;best=m;}
  }
  var d="";
  best.forEach((row,y)=>{row.forEach((v,x)=>{if(v)d+="M"+(x+4)+" "+(y+4)+"h1v1h-1z";});});
  var t=mk("div");
  t.innerHTML='<svg viewBox="0 0 45 45" role="img" shape-rendering="crispEdges"><path fill="#fff" d="M0 0h45v45H0z"/><path d="'+d+'"/></svg>';
  t.firstChild.setAttribute("aria-label",label);
  return t.firstChild;
}
