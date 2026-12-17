"use strict";
/* Real QR encoder (byte mode, EC M, v1-10), no external lib. */
const QR_ECC_M=[-1,10,16,26,18,24,16,18,22,22,26];
const QR_BLK_M=[-1,1,1,1,2,2,4,4,4,5,5];
const QR_ALIGN=[[],[],[6,18],[6,22],[6,26],[6,30],[6,34],[6,22,38],[6,24,42],[6,26,46],[6,28,50]];
function qrGfMul(x,y){let z=0;for(let i=7;i>=0;i--){z=(z<<1)^((z>>>7)*0x11D);if(((y>>>i)&1)!==0)z^=x}return z}
function qrRsDivisor(deg){const r=new Array(deg).fill(0);r[deg-1]=1;let root=1;
  for(let i=0;i<deg;i++){for(let j=0;j<r.length;j++){r[j]=qrGfMul(r[j],root);if(j+1<r.length)r[j]^=r[j+1]}root=qrGfMul(root,2)}return r}
function qrRsRemainder(data,div){const r=new Array(div.length).fill(0);
  for(const b of data){const f=b^r.shift();r.push(0);div.forEach((c,i)=>r[i]^=qrGfMul(c,f))}return r}
function qrRawDataModules(ver){let r=(16*ver+128)*ver+64;
  if(ver>=2){const na=Math.floor(ver/7)+2;r-=(25*na-10)*na-55;if(ver>=7)r-=36}return r}
function qrDataCapacity(ver){return Math.floor(qrRawDataModules(ver)/8)-QR_ECC_M[ver]*QR_BLK_M[ver]}
function qrEncodeBytes(bytes){
  let ver=1;while(ver<=10&&qrDataCapacity(ver)<bytes.length+(ver<10?2:3))ver++;
  if(ver>10)return null;
  const cap=qrDataCapacity(ver),bits=[];
  const push=(v,n)=>{for(let i=n-1;i>=0;i--)bits.push((v>>>i)&1)};
  push(0b0100,4);push(bytes.length,ver<10?8:16);bytes.forEach(b=>push(b,8));
  push(0,Math.min(4,cap*8-bits.length));
  while(bits.length%8)bits.push(0);
  for(let pad=0xEC;bits.length<cap*8;pad^=0xEC^0x11)push(pad,8);
  const data=[];for(let i=0;i<bits.length;i+=8)data.push(parseInt(bits.slice(i,i+8).join(""),2));
  const eccLen=QR_ECC_M[ver],nBlk=QR_BLK_M[ver],div=qrRsDivisor(eccLen);
  const shortLen=Math.floor(cap/nBlk),longCount=cap%nBlk,blocks=[];let k=0;
  for(let i=0;i<nBlk;i++){const len=shortLen+(i>=nBlk-longCount?1:0);
    const blk=data.slice(k,k+len);k+=len;blocks.push({data:blk,ecc:qrRsRemainder(blk,div)})}
  const out=[];const maxLen=Math.max(...blocks.map(b=>b.data.length));
  for(let i=0;i<maxLen;i++)blocks.forEach(b=>{if(i<b.data.length)out.push(b.data[i])});
  for(let i=0;i<eccLen;i++)blocks.forEach(b=>out.push(b.ecc[i]));
  return {ver,codewords:out};
}
function qrMatrix(text){
  const enc=qrEncodeBytes([...new TextEncoder().encode(text)]);if(!enc)return null;
  const {ver,codewords}=enc,size=ver*4+17;
  const mod=Array.from({length:size},()=>new Array(size).fill(null));
  const set=(x,y,v)=>{if(0<=x&&x<size&&0<=y&&y<size)mod[y][x]=v};
  for(let i=0;i<size;i++){set(6,i,i%2===0);set(i,6,i%2===0)}
  const finder=(x,y)=>{for(let dy=-4;dy<=4;dy++)for(let dx=-4;dx<=4;dx++){
    const d=Math.max(Math.abs(dx),Math.abs(dy));set(x+dx,y+dy,d!==2&&d!==4)}};
  finder(3,3);finder(size-4,3);finder(3,size-4);
  const al=QR_ALIGN[ver];
  for(const a of al)for(const b of al){
    if((a===al[0]&&b===al[0])||(a===al[0]&&b===al[al.length-1])||(a===al[al.length-1]&&b===al[0]))continue;
    for(let dy=-2;dy<=2;dy++)for(let dx=-2;dx<=2;dx++)
      set(b+dx,a+dy,Math.max(Math.abs(dx),Math.abs(dy))!==1)}
  for(let i=0;i<9;i++){set(8,i,false);set(i,8,false)}
  for(let i=0;i<8;i++){set(size-1-i,8,false);set(8,size-1-i,false)}
  set(8,size-8,true);
  if(ver>=7){let rem=ver;for(let i=0;i<12;i++)rem=(rem<<1)^((rem>>>11)*0x1F25);
    const vb=ver<<12|rem;
    for(let i=0;i<18;i++){const bit=((vb>>>i)&1)!==0;
      set(size-11+i%3,Math.floor(i/3),bit);set(Math.floor(i/3),size-11+i%3,bit)}}
  const bits=[];codewords.forEach(c=>{for(let i=7;i>=0;i--)bits.push((c>>>i)&1)});
  let bi=0;
  for(let right=size-1;right>=1;right-=2){
    if(right===6)right=5;
    for(let vert=0;vert<size;vert++)for(let j=0;j<2;j++){
      const x=right-j,upward=((right+1)&2)===0,y=upward?size-1-vert:vert;
      if(mod[y][x]===null){mod[y][x]=bi<bits.length?bits[bi]===1:false;bi++}}}
  const maskFn=[(x,y)=>(x+y)%2===0,(x,y)=>y%2===0,(x,y)=>x%3===0,
    (x,y)=>(x+y)%3===0,(x,y)=>(Math.floor(y/2)+Math.floor(x/3))%2===0,
    (x,y)=>x*y%2+x*y%3===0,(x,y)=>(x*y%2+x*y%3)%2===0,(x,y)=>((x+y)%2+x*y%3)%2===0];
  function funcAt(x,y){
    if(x===6||y===6)return true;
    if(x<9&&y<9||x>=size-8&&y<9||x<9&&y>=size-8)return true;
    if(ver>=7&&(x>=size-11&&y<6||y>=size-11&&x<6))return true;
    for(const a of al)for(const b of al){
      if((a===al[0]&&b===al[0])||(a===al[0]&&b===al[al.length-1])||(a===al[al.length-1]&&b===al[0]))continue;
      if(Math.abs(x-b)<=2&&Math.abs(y-a)<=2)return true}
    return false}
  let best=null,bestScore=1e18;
  for(let m=0;m<8;m++){
    const cand=mod.map((row,y)=>row.map((v,x)=>funcAt(x,y)?v:(maskFn[m](x,y)?!v:v)));
    // format bits for EC M (format indicator 00) + mask m
    let dataBits=m;let rem=dataBits;
    for(let i=0;i<10;i++)rem=(rem<<1)^((rem>>>9)*0x537);
    const fmt=((dataBits<<10)|rem)^0x5412;
    const fb=i=>((fmt>>>i)&1)!==0;
    for(let i=0;i<=5;i++)cand[i][8]=fb(i);
    cand[7][8]=fb(6);cand[8][8]=fb(7);cand[8][7]=fb(8);
    for(let i=9;i<15;i++)cand[8][14-i]=fb(i);
    for(let i=0;i<8;i++)cand[8][size-1-i]=fb(i);
    for(let i=8;i<15;i++)cand[size-15+i][8]=fb(i);
    cand[size-8][8]=true;
    let score=0; // simple penalty: runs + 2x2 blocks + balance (approx of spec)
    const runScore=line=>{let sc=0,run=1;for(let i=1;i<=line.length;i++){
      if(i<line.length&&line[i]===line[i-1])run++;
      else{if(run>=5)sc+=run-2;run=1}}return sc};
    for(let y=0;y<size;y++){score+=runScore(cand[y]);score+=runScore(cand.map(r=>r[y]))}
    for(let y=0;y<size-1;y++)for(let x=0;x<size-1;x++)
      if(cand[y][x]===cand[y][x+1]&&cand[y][x]===cand[y+1][x]&&cand[y][x]===cand[y+1][x+1])score+=3;
    const dark=cand.flat().filter(Boolean).length,total=size*size;
    score+=Math.floor(Math.abs(dark*20-total*10)/total)*10;
    if(score<bestScore){bestScore=score;best=cand}}
  return best;
}
function ggQrSvg(text){
  const m=qrMatrix(text); if(!m) return null;
  const n=m.length,cells=[];
  m.forEach((row,y)=>row.forEach((v,x)=>{if(v)cells.push('<rect x="'+(x+2)+'" y="'+(y+2)+'" width="1" height="1"/>')}));
  return '<svg viewBox="0 0 '+(n+4)+' '+(n+4)+'" fill="#202A27" role="img" aria-label="QR لینک اشتراک"><rect width="'+(n+4)+'" height="'+(n+4)+'" fill="#fff"/>'+cells.join("")+'</svg>';
}
if(typeof module!=="undefined")module.exports={qrMatrix,ggQrSvg};
