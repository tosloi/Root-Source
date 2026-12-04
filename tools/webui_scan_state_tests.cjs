const fs=require('node:fs');
const vm=require('node:vm');
const assert=require('node:assert/strict');
const {JSDOM}=require('../build/report-test/node_modules/jsdom');
const html=fs.readFileSync('assets/webui/index.html','utf8'),script=fs.readFileSync('assets/webui/app.js','utf8');
function harness(reduced){
 const dom=new JSDOM(html,{url:'https://root.invalid/'}),w=dom.window,d=w.document;
 let now=0,id=0;const frames=new Map(),timers=new Map(),messages=[];
 Object.defineProperty(d,'fonts',{value:{ready:Promise.resolve()}});
 w.Element.prototype.animate=()=>({cancel(){}});
 w.Element.prototype.getAnimations=()=>[];
 w.Element.prototype.getBoundingClientRect=()=>({left:0,top:0,right:640,bottom:360,width:640,height:360});
 w.SVGElement.prototype.getTotalLength=()=>100;
 w.SVGElement.prototype.getPointAtLength=t=>({x:Math.cos(t)*50,y:Math.sin(t)*50});
 w.chrome={webview:{postMessage:m=>messages.push(m)}};
 const context={window:w,document:d,console,CustomEvent:w.CustomEvent,ResizeObserver:class{observe(){}},
  matchMedia:()=>({matches:reduced}),performance:{now:()=>now},
  requestAnimationFrame:fn=>{frames.set(++id,fn);return id;},cancelAnimationFrame:key=>frames.delete(key),
  setTimeout:(fn,delay)=>{timers.set(++id,{fn,at:now+delay});return id;},clearTimeout:key=>timers.delete(key)};
 vm.runInNewContext(script,context);
 function tick(time){now=time;for(const [key,timer]of [...timers])if(timer.at<=now){timers.delete(key);timer.fn();}
  const batch=[...frames];frames.clear();for(const[,fn]of batch)fn(now);
 }
 return {w,d,messages,tick,close:()=>w.close()};
}
for(const reduced of [true,false]){
 const h=harness(reduced),start=h.d.querySelector('#start'),results=h.d.querySelector('#show-results'),stage=h.d.querySelector('.stage');
 h.w.rootScanComplete(99,true); // A stray completion while idle cannot expose a result.
 assert.equal(results.disabled,true);
 start.click();assert.deepEqual(h.messages,['start']);
 for(const time of [16,500,1600,5000,15000,90000])h.tick(time);
 assert.equal(start.disabled,true,'slow/native pending scan must keep start disabled');
 assert.equal(results.disabled,true,'no results while native scan is still pending');
 assert.equal(stage.classList.contains('has-results'),false);
 h.w.rootSetProgress(100);h.tick(91000);
 assert.equal(results.disabled,true,'100% progress is not completion/report availability');
 results.dispatchEvent(new h.w.Event('click'));assert.deepEqual(h.messages,['start'],'early results action cannot reach native host');
 h.w.rootScanComplete(123,true);h.w.rootScanComplete(123,false); // Duplicate completion must not reverse success.
 for(const time of [93000,95000,98000,101000,104000])h.tick(time);
 assert.equal(results.disabled,false,'successful completion exposes a usable result');
 results.click();assert.equal(h.messages.at(-1),'results');
 start.click();h.tick(106000);h.tick(108000);assert.equal(results.disabled,true,'retry resets old report state');
 h.w.rootScanComplete(123,false);
 for(const time of [111000,114000,117000,120000,123000])h.tick(time);
 assert.equal(results.disabled,true,'failure never exposes results');assert.equal(start.disabled,false,'failure allows retry');
 assert.equal(stage.classList.contains('has-results'),false);
 h.close();
}
console.log('PASS full embedded UI: reduced/normal motion, delayed frames, pending native scan, early 100%, guarded result action, real completion, duplicate notification and failed retry');
