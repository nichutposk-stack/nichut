// Checks Bill Bex's own barcode reader (used for phone cameras on iPhone) with barcodes drawn here:
// every type, upside down, sideways, blurry, noisy, faint, off centre. Also UPC-E <-> UPC-A conversion.
// Run: node tests/barcode_test.js   (exits 1 if anything fails)
const fs=require('fs'),path=require('path');
const h=fs.readFileSync(path.join(__dirname,'..','index.html'),'utf8');
const a=h.indexOf('/* ---- Barcode reader for phone cameras'),b=h.indexOf('/* ---- Phone camera scanning');
if(a<0||b<0){console.log('FAIL barcode reader not found in index.html');process.exit(1)}
const c128=h.split('\n').find(l=>l.startsWith('const C128='));
const api=new Function(c128+'\n'+h.slice(a,b)+'\nreturn{bxScan,bcAlts,bxEtoA,bxAtoE,C128};')();
let seed=12345;const rnd=()=>(seed=(seed*1103515245+12345)%2147483648)/2147483648;
const L=['0001101','0011001','0010011','0111101','0100011','0110001','0101111','0111011','0110111','0001011'],G=L.map(x=>[...x].map(c=>c==='1'?'0':'1').reverse().join('')),R=L.map(x=>[...x].map(c=>c==='1'?'0':'1').join(''));
const PAR=['LLLLLL','LLGLGG','LLGGLG','LLGGGL','LGLLGG','LGGLLG','LGGGLL','LGLGLG','LGLGGL','LGGLGL'],UE=['GGGLLL','GGLGLL','GGLLGL','GGLLLG','GLGGLL','GLLGGL','GLLLGG','GLGLGL','GLGLLG','GLLGLG'];
const ck=s=>{let t=0;const n=s.length;for(let i=0;i<n;i++)t+=(+s[i])*((n-i)%2?3:1);return(10-t%10)%10};
const ean13=d12=>{const d=d12+ck(d12),p=PAR[+d[0]];let m='101';for(let i=1;i<7;i++)m+=(p[i-1]==='L'?L:G)[+d[i]];m+='01010';for(let i=7;i<13;i++)m+=R[+d[i]];return[m+'101',d[0]==='0'?d.slice(1):d]};
const ean8=d7=>{const d=d7+ck(d7);let m='101';for(let i=0;i<4;i++)m+=L[+d[i]];m+='01010';for(let i=4;i<8;i++)m+=R[+d[i]];return[m+'101',d]};
const upce=ns6=>{const x=api.bxEtoA(ns6),c=+x[11];let p=UE[c];if(ns6[0]==='1')p=[...p].map(q=>q==='G'?'L':'G').join('');let m='101';for(let i=0;i<6;i++)m+=(p[i]==='L'?L:G)[+ns6[1+i]];return[m+'010101',ns6+c]};
const code128=t=>{const v=[...t].map(c=>c.charCodeAt(0)-32);let k=104;v.forEach((x,i)=>k+=x*(i+1));const w=[104,...v,k%103,106].map(i=>api.C128[i]).join('');let m='',dark=true;for(const ch of w){m+=(dark?'1':'0').repeat(+ch);dark=!dark}return[m,t]};
function draw(mod,{W=640,H=480,mw=2.4,blur=1.2,noise=12,rot=0,contrast=150,off=0}){const g=new Uint8Array(W*H),tot=mod.length*mw,x0=(W-tot)/2+off;
  for(let y=0;y<H;y++)for(let x=0;x<W;x++){const bx=rot===90?y:x,pos=rot===180?W-1-bx:bx,xx=rot===90?pos-(H-tot)/2:pos-x0;let v=0;
    for(let s=-1;s<=1;s++){const q=Math.floor((xx+s*blur*.6)/mw);v+=(q>=0&&q<mod.length&&mod[q]==='1')?1:0}v/=3;
    const band=rot===90?(x>W*.15&&x<W*.85):(y>H*.15&&y<H*.85),bg=200+30*(x/W)-20*(y/H);g[y*W+x]=Math.max(0,Math.min(255,bg-(band?v:0)*contrast+(rnd()-.5)*2*noise))}return g}
let pass=0,fail=0;const ok=(name,c,info)=>{if(c)pass++;else{fail++;console.log('FAIL',name,info||'')}};
const cases=[['EAN-13',ean13('590123412345')],['UPC-A',ean13('003600029145')],['EAN-8',ean8('9638507')],['UPC-E',upce('0123456')],['UPC-E system 1',upce('1654321')],['Code 128 receipt',code128('R1042')],['Code 128 member card',code128('M00012345')]];
const views=[['plain',{}],['big',{mw:3.7,blur:2}],['noisy',{noise:30}],['upside down',{rot:180}],['sideways',{rot:90}],['faint',{contrast:70}],['off centre',{off:-90}]];
for(const[n,[mod,want]]of cases)for(const[vn,o]of views){const W=o.rot===90?480:640,H=o.rot===90?640:480,res=api.bxScan(draw(mod,{...o,W,H}),W,H);ok(n+' '+vn,res.some(r=>r.code===want),'want '+want+' got '+JSON.stringify(res))}
let fp=0;for(let t=0;t<30;t++){const g=new Uint8Array(640*480);for(let i=0;i<g.length;i++)g[i]=rnd()<.5?40:220;if(api.bxScan(g,640,480).length)fp++}ok('no false reads on random noise',fp===0,fp+' false reads');
let rt=0;for(let i=0;i<3000;i++){const e=String(Math.floor(rnd()*2))+String(Math.floor(rnd()*1e6)).padStart(6,'0'),A=api.bxEtoA(e),E=api.bxAtoE(A);if(!E||api.bxEtoA(E.slice(0,7))!==A||E[7]!==A[11])rt++}ok('UPC-E to UPC-A and back, same product (3000 codes)',rt===0,rt+' wrong');
ok('bcAlts adds the leading 0',api.bcAlts('012345678905').includes('0012345678905'));
ok('bcAlts finds the short UPC-E',api.bcAlts('012345000065').includes('01234565'));
console.log(`${pass} of ${pass+fail} barcode checks passed`);process.exit(fail?1:0);
