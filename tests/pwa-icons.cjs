// Run with the same Playwright / CHROME setup as inventory.cjs. Use --write to
// compile the install icons from the portal logo, then bump their URL versions.
const {chromium}=require('playwright');
const fs=require('node:fs');
const path=require('node:path');
const assert=require('node:assert/strict');
const root=path.join(__dirname,'../internal/httpapp/web');
const svg=fs.readFileSync(path.join(root,'icon.svg'),'utf8');
const manifest=JSON.parse(fs.readFileSync(path.join(root,'manifest.webmanifest')));

(async()=>{
 const browser=await chromium.launch({executablePath:process.env.CHROME});
 try{
  const page=await browser.newPage();
  for(const size of [192,512]){
   const icon=manifest.icons.find(i=>i.sizes===`${size}x${size}`&&i.type==='image/png');
   const file=path.join(root,path.basename(new URL(icon.src,'https://portal.example').pathname));
   const previous=process.argv.includes('--write')?null:fs.readFileSync(file).toString('base64');
   const result=await page.evaluate(async({svg,size,previous})=>{
    const logo=new DOMParser().parseFromString(svg,'image/svg+xml').documentElement;
    // The launcher supplies its own mask. Extend the tile to the square corners.
    logo.querySelector('rect').removeAttribute('rx');
    logo.setAttribute('width',size*4);
    logo.setAttribute('height',size*4);
    const image=new Image();
    image.src='data:image/svg+xml;charset=utf-8,'+encodeURIComponent(logo.outerHTML);
    await image.decode();
    const canvas=document.createElement('canvas');
    canvas.width=canvas.height=size;
    const ctx=canvas.getContext('2d',{willReadFrequently:true});
    ctx.imageSmoothingQuality='high';
    ctx.drawImage(await createImageBitmap(image),0,0,size,size);
    if(!previous)return canvas.toDataURL().split(',')[1];
    const expected=ctx.getImageData(0,0,size,size).data;
    image.src='data:image/png;base64,'+previous;
    await image.decode();
    if(image.width!==size||image.height!==size)return 'incorrect size';
    ctx.clearRect(0,0,size,size);
    ctx.drawImage(image,0,0);
    const actual=ctx.getImageData(0,0,size,size).data;
    // Allow small differences in edge antialiasing between browser builds.
    return actual.every((value,i)=>Math.abs(value-expected[i])<48);
   },{svg,size,previous});
   if(previous)assert.equal(result,true,icon.src+' differs from icon.svg');
   else fs.writeFileSync(file,Buffer.from(result,'base64'));
   console.log(icon.src,previous?'passed':'generated');
  }
 }finally{await browser.close();}
})().catch(err=>{console.error(err);process.exitCode=1;});
