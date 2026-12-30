// Fixed, offline narration. No network API or browser voice pack required.
function hollyPlayer(samples,update){
 let context,analyser,source,epoch=0,pending=[],loading=false,active=false;
 const cache=new Map(),freq=new Uint8Array(64);
 function stop(){
   ++epoch;pending=[];loading=false;active=false;
   if(source){source.onended=null;try{source.stop()}catch{}source.disconnect();source=null}
   update('idle');
 }
 function error(){
   stop();update('blocked')
 }
 function prime(){
   try{
     if(!context){
       context=new (window.AudioContext||window.webkitAudioContext)();
       analyser=context.createAnalyser();analyser.fftSize=128;analyser.connect(context.destination)
     }
     if(context.state!=='running'){
       const n=epoch;context.resume().catch(()=>{if(n===epoch)error()});
       setTimeout(()=>{if(n===epoch&&context.state!=='running'&&(active||pending.length||loading))error()},1400);
     }
     return true
   }catch{error();return false}
 }
 async function next(){
   if(loading||active||!pending.length)return;
   const n=epoch,key=pending.shift();loading=true;
   try{
     if(!cache.has(key)){
       const data=Uint8Array.from(atob(samples[key]),c=>c.charCodeAt(0));
       cache.set(key,await context.decodeAudioData(data.buffer))
     }
     if(n!==epoch)return;
     loading=false;source=context.createBufferSource();source.buffer=cache.get(key);source.connect(analyser);
     source.onended=()=>{if(n===epoch){source.disconnect();source=null;active=false;if(pending.length)next();else update('idle')}};
     active=true;source.start();update('speaking')
   }catch{if(n===epoch)error()}
 }
 function play(keys,enqueue=false){
   if(!enqueue)stop();
   if(!prime())return;
   pending.push(...keys.filter(k=>Object.hasOwn(samples,k)));next();
 }
 function level(){
   if(!active||!analyser)return 0;
   analyser.getByteFrequencyData(freq);
   let v=0;for(let i=1;i<12;i++)v+=freq[i];
   return Math.min(1,v/1450)
 }
 return {stop,prime,play,level,get busy(){return active||loading||!!pending.length}}
}
