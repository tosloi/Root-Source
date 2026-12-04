const fs=require('node:fs');
const assert=require('node:assert/strict');
const {JSDOM,VirtualConsole}=require('../build/report-test/node_modules/jsdom');
const html=fs.readFileSync(process.argv[2]||'report-preview.html','utf8');
const errors=[],vc=new VirtualConsole();vc.on('jsdomError',e=>errors.push(e.message));
const dom=new JSDOM(html,{runScripts:'dangerously',virtualConsole:vc,pretendToBeVisual:true,beforeParse(w){w.HTMLCanvasElement.prototype.getContext=function(){const isTree=this.id==='tree-fill';return {setTransform(){},fillRect(){},clearRect(){},drawImage(){},getImageData(){return {data:new Uint8ClampedArray([3,3,3,255,7,7,7,255,85,85,85,255,80,180,35,255])}},putImageData(pixels){if(isTree)assert.deepEqual([...pixels.data],[3,3,3,0,7,7,7,0,85,85,85,255,80,180,35,255])}}}}});
const d=dom.window.document;
assert.deepEqual(errors,[]);
const data=JSON.parse(d.getElementById('report-data').textContent);
assert.deepEqual(Object.keys(data).sort(),['discord_accounts','findings','logs','minecraft_accounts','preview']);
assert.equal(data.findings.length,5,'repeat names collapse across different private sources');
for(const row of data.findings)assert.deepEqual(Object.keys(row).sort(),['category','explanation','message','next_step']);
for(const forbidden of ['PRIVATE_NOTE_SENTINEL','PRIVATE_PATH_SENTINEL','PRIVATE_EVIDENCE_SENTINEL','sample-mod.jar','Synthetic preview:','140001020','7FFEDEADBEEF','PRIVATE_RESOURCE_SENTINEL','PRIVATE_ACCOUNT_SENTINEL','SECRET_TOKEN_SENTINEL','PRIVATE_LOG_SENTINEL'])assert.ok(!html.includes(forbidden),forbidden+' must not be exported');
assert.ok(!/0x[0-9a-f]+/i.test(d.getElementById('report-data').textContent),'no formatted addresses, even inside names');
assert.equal(data.findings.at(-1).message,'Private image (review)');
assert.equal(data.minecraft_accounts.length,2);assert.equal(data.discord_accounts.length,3);assert.equal(data.logs.length,5);
for(const a of data.minecraft_accounts)assert.deepEqual(Object.keys(a).sort(),['name','source']);
for(const a of data.discord_accounts)assert.deepEqual(Object.keys(a).sort(),['id','name','source']);
for(const entry of data.logs)assert.deepEqual(Object.keys(entry).sort(),['count','description','status','title','unit']);
const ids=[...d.querySelectorAll('[id]')].map(e=>e.id);assert.equal(new Set(ids).size,ids.length);
const rows=()=>[...d.querySelectorAll('#list>article.finding')];
assert.equal(rows().length,5);
assert.equal(d.getElementById('overviewTotal').textContent,'5');
assert.equal(d.querySelectorAll('#breakdown .breakdown-row').length,5);
assert.equal(d.getElementById('sectionTotal').textContent,'5');
for(const row of rows()){
 assert.equal(row.children.length,2);const button=row.querySelector('.finding-toggle'),description=row.querySelector('.finding-description');
 assert.ok(button);assert.equal(button.getAttribute('aria-expanded'),'false');assert.equal(description.hidden,true);
 assert.ok(description.querySelector('.finding-explanation').textContent.length>30);assert.ok(description.querySelector('.finding-next-step').textContent.startsWith('Next step: '));
 assert.equal(row.querySelector('a,details,summary,input'),null);
 button.click();assert.equal(button.getAttribute('aria-expanded'),'true');assert.equal(description.hidden,false);
 button.click();assert.equal(button.getAttribute('aria-expanded'),'false');assert.equal(description.hidden,true);
}
assert.equal(d.querySelector('details,summary,#expandAll,#collapseAll,.path-actions,.context,.finding-body'),null);
assert.equal(d.querySelector('#list img'),null,'untrusted title remains text');
d.querySelector('[data-category=warning]').click();assert.equal(rows().length,4);assert.equal(d.getElementById('sectionTitle').textContent,'Warnings');assert.equal(d.getElementById('sectionTotal').textContent,'4');
const search=d.getElementById('search');
function query(value){search.value=value;search.dispatchEvent(new dom.window.Event('input'));}
query('aimassist');assert.equal(rows().length,1);
for(const privateQuery of ['sample-mod.jar','PRIVATE_EVIDENCE_SENTINEL','does not establish behavior']){query(privateQuery);assert.equal(rows().length,0);assert.ok(d.querySelector('.empty'));}
query('');d.querySelector('[data-category=detect]').click();assert.equal(rows().length,0);assert.ok(d.querySelector('.empty'));
d.querySelector('[data-category=all]').click();assert.equal(rows().length,5);
assert.match(d.getElementById('categoryHelp').textContent,/not a count of confirmed cheats/);
d.querySelector('[data-category=minecraft]').click();assert.equal(d.querySelectorAll('.reference-row').length,2);assert.match(d.getElementById('list').textContent,/OakPlayer/);assert.match(d.getElementById('categoryHelp').textContent,/not verified account ownership/);assert.ok(d.querySelector('.overview').hidden);
query('leaf');assert.equal(d.querySelectorAll('.reference-row').length,1);query('');
d.querySelector('[data-category=discord]').click();assert.equal(d.querySelectorAll('.reference-row').length,3);assert.match(d.getElementById('list').textContent,/sample_user/);assert.match(d.getElementById('list').textContent,/Username unavailable/);assert.equal(d.querySelector('#list img'),null,'untrusted public username is text, never markup');
query('223456789012345678');assert.equal(d.querySelectorAll('.reference-row').length,1);query('');
d.querySelector('[data-category=logs]').click();assert.equal(d.querySelectorAll('.activity-row').length,5);assert.match(d.getElementById('list').textContent,/Unavailable/);query('registry');assert.equal(d.querySelectorAll('.activity-row').length,1);query('');
d.querySelector('[data-category=all]').click();assert.equal(rows().length,5);assert.equal(d.querySelector('.overview').hidden,false);
const zero=html.replace(/(<script id="report-data" type="application\/json">)([\s\S]*?)(<\/script>)/,(_,a,json,b)=>{const value=JSON.parse(json);value.findings=[];return a+JSON.stringify(value).replace(/</g,"\\u003c")+b});
const clean=new JSDOM(zero,{runScripts:'dangerously',virtualConsole:vc,pretendToBeVisual:true,beforeParse(w){w.HTMLCanvasElement.prototype.getContext=function(){const isTree=this.id==='tree-fill';return {setTransform(){},fillRect(){},clearRect(){},drawImage(){},getImageData(){return {data:new Uint8ClampedArray([3,3,3,255,7,7,7,255,85,85,85,255,80,180,35,255])}},putImageData(pixels){if(isTree)assert.deepEqual([...pixels.data],[3,3,3,0,7,7,7,0,85,85,85,255,80,180,35,255])}}}}});
assert.match(clean.window.document.querySelector('.empty').textContent,/does not guarantee/);
assert.equal(d.querySelector('.intro,.metrics'),null);
assert.equal(d.querySelector('.brand strong').textContent,'root');
assert.ok(d.querySelector('link[rel="icon"]').href.startsWith('data:image/png;base64,iVBOR'));
assert.deepEqual(errors,[]);dom.window.close();clean.window.close();
process.stdout.write('PASS public explanations with private-field omission, address/metadata omission, duplicate names, click-to-open public descriptions, account names/IDs/provenance, safe activity logs, category/name search, safe text, empty state and unique IDs\n');

(async()=>{
 async function fixture(reduced=false,broken=false,stalled=false){
  let now=0,next=0;const timers=new Map(),frames=new Map();
  const instance=new JSDOM(html,{runScripts:'dangerously',virtualConsole:vc,beforeParse(w){
   w.matchMedia=()=>({matches:reduced});
   w.HTMLCanvasElement.prototype.getContext=function(){const isTree=this.id==='tree-fill';return {setTransform(){},fillRect(){},clearRect(){},drawImage(){},getImageData(){return {data:new Uint8ClampedArray([3,3,3,255,7,7,7,255,85,85,85,255,80,180,35,255])}},putImageData(pixels){if(isTree)assert.deepEqual([...pixels.data],[3,3,3,0,7,7,7,0,85,85,85,255,80,180,35,255])}}};
   w.HTMLImageElement.prototype.decode=()=>stalled?new Promise(()=>{}):broken?Promise.reject(new Error('owned image failure')):Promise.resolve();
   w.setTimeout=(fn,delay)=>{const id=++next;timers.set(id,{fn,at:now+delay});return id};w.clearTimeout=id=>timers.delete(id);
   w.requestAnimationFrame=fn=>{const id=++next;frames.set(id,fn);return id};w.cancelAnimationFrame=id=>frames.delete(id);
  }});
  const doc=instance.window.document;
  const advance=(ms,paint=true)=>{now+=ms;for(const [id,timer]of [...timers])if(timer.at<=now){timers.delete(id);timer.fn()}if(paint){const batch=[...frames];frames.clear();for(const[,fn]of batch)fn(now)}};
  assert.equal(doc.getElementById('report-content').hidden,true,'results start behind black loader');
  assert.ok(doc.getElementById('report-content').hasAttribute('inert'));
  await Promise.resolve();await Promise.resolve();await new Promise(resolve=>setImmediate(resolve));
  return {instance,doc,advance};
 }
 for(const reduced of [false,true]){
  const f=await fixture(reduced);f.advance(0);assert.equal(f.doc.querySelector('.loader-tree').style.opacity,'0');
  const frames=new Set();
  for(let i=0;i<64;++i){f.advance(50);const tree=f.doc.getElementById('tree-fill');if(tree)frames.add(tree.dataset.frame);assert.equal(f.doc.getElementById('report-content').hidden,true)}
  assert.equal(frames.size,61,'every original fill frame is drawn with either motion preference');
  assert.equal(f.doc.getElementById('tree-fill').dataset.frame,'60','original full-color frame completes before reveal');
  f.advance(200);assert.equal(f.doc.getElementById('report-content').hidden,false);assert.equal(f.doc.getElementById('report-content').style.opacity,'');assert.ok(f.doc.getElementById('report-content').hasAttribute('inert'));
  const scales=new Set(),phases=new Set();
  for(let i=0;i<100;++i){f.advance(16);const loader=f.doc.getElementById('report-loader');if(loader){scales.add(loader.dataset.zoom);phases.add(loader.dataset.phase);assert.equal(f.doc.getElementById('report-content').style.opacity,'','results stay visible behind the cutout');assert.ok(f.doc.getElementById('report-content').hasAttribute('inert'),'page stays inert during portal')}}
  assert.ok(scales.size>15,'tree cutout zooms through intermediate sizes');assert.ok(phases.has('gray')&&phases.has('portal'),'full tree turns gray before the portal zoom');
  assert.equal(f.doc.getElementById('report-content').hasAttribute('inert'),false);assert.equal(f.doc.getElementById('report-loader'),null);f.instance.window.close();
 }
 let f=await fixture();f.advance(0);f.advance(4000);assert.equal(f.doc.getElementById('tree-fill').dataset.frame,'0','delayed frames do not jump to full');assert.equal(f.doc.getElementById('report-content').hidden,true);f.instance.window.close();
 f=await fixture(false,true);assert.equal(f.doc.getElementById('report-content').hidden,false,'failed asset never traps page');f.instance.window.close();
 f=await fixture(false,false,true);f.advance(6000,false);assert.equal(f.doc.getElementById('report-content').hidden,false,'stalled decoder has a bounded fallback');f.instance.window.close();
 f=await fixture();f.advance(12000,false);assert.equal(f.doc.getElementById('report-content').hidden,false,'missing frame delivery has a bounded fallback');f.instance.window.close();
 assert.deepEqual(errors,[]);process.stdout.write('PASS original GIF frames, transparent background with preserved tree colors, gray-to-transparent tree portal zoom, delayed-frame protection and recovery\n');
})().catch(error=>{console.error(error);process.exitCode=1});
