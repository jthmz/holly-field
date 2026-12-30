const pictures=__PORTRAITS__, portrait=document.querySelector('.portrait img'),fog=$('shafts');
const reduced=matchMedia('(prefers-reduced-motion: reduce)');
let scene='Trace',light=null;
function showArt(key){
 scene=key;portrait.src='data:image/webp;base64,'+pictures[key];
 $('look').textContent='Look / '+key;
}
$('look').onclick=()=>{const keys=Object.keys(pictures);showArt(keys[(keys.indexOf(scene)+1)%keys.length])};
const colors={Trace:[.23,.94,1],Dawn:[1,.75,.39],Pulse:[1,.37,.7],Original:[.39,.65,1]};
function animate(){
 if(!light&&!reduced.matches)light=hollyLight(fog,()=>({motion:1,voice:speaker.level(),tint:colors[scene],busy:false}))
}
animate();window.addEventListener('pageshow',animate);
window.addEventListener('pagehide',()=>{light?.();light=null;speaker.stop()});
reduced.addEventListener('change',()=>{light?.();light=null;animate()});
window.addEventListener('beforeprint',()=>{speaker.stop();portrait.src='data:image/webp;base64,'+pictures.Trace});
window.addEventListener('afterprint',()=>showArt(scene));
showArt(scene);
