// Reconstruct the collected event order. A receipt has states only.
function deck(){
 const host=$('deck'), inv=run.inventory, rows=run.rows, flags=rows.filter(x=>x.state!=='observed');
 const packs={'Connectivity':'link ip route dns time','System policy':'tcp fw auto mac lock patch forward','Log readiness':'log audit journal space','Link sample':'traffic packets rxerr txerr drops'};
 const packRows=Object.entries(packs).map(([name,keys])=>{
  const group=rows.filter(x=>keys.split(' ').includes(x.id));
  return group.length?'<div>'+name+' '+group.filter(x=>x.state!=='unknown').length+'/'+group.length+'<span>'+group.map(x=>'<i class="d-'+x.state+'" title="'+controls[x.id][0]+' / '+labels[x.state]+'"></i>').join('')+'</span></div>':''
 }).join('');
 const events=[...rows,...(run.samples||[])].sort((a,b)=>a.ms-b.ms);
 const list=events.map((r,i)=>'<button data-event="'+i+'" class="d-'+r.state+'"><time>'+(r.ms==null?'#'+String(i+1).padStart(2,'0'):'+'+(r.ms/1000).toFixed(2))+'</time><span>'+esc(r.id==='sample'?r.note:controls[r.id][0])+'</span><b>'+(r.state==='unknown'?'GAP':r.state==='review'?'REVIEW':'OBS')+'</b></button>').join('');
 const make=(name,body)=>'<div class="cell"><strong>'+name+'</strong>'+body+'</div>';
 const audit=inv?'<b>'+inv.total.toLocaleString()+' installed</b> &middot; '+inv.incomplete+' incomplete<br>'+Object.entries(inv.missing).map(([k,v])=>k+' missing '+v).join(' / ')+'<br>'+inv.duplicates+' duplicate keys / '+inv.partial+' unsettled / '+inv.invalid+' unreadable states<p>'+(inv.partial+inv.incomplete+inv.invalid+inv.duplicates?'Review package manager records before relying on this inventory.':'No gaps in the fields checked.')+' Counts describe metadata only.</p>':'No package data in this run.';
 host.innerHTML=make('01 &nbsp; / &nbsp; '+(run.receipt?'RECEIPT &middot; STATES ONLY':'RECORDED EVENTS')+' &nbsp; &middot; &nbsp; '+rows.length+' RESULTS','<div id="eventList">'+list+'</div>')+
 make('02 &nbsp; / &nbsp; COVERAGE &middot; EVIDENCE RETURNED','<div id="packs">'+packRows+'</div>')+
 make('03 &nbsp; / &nbsp; REVIEW &amp; GAPS','<div id="hot">'+(flags.map(r=>'<button class="d-'+r.state+'" data-event="'+events.indexOf(r)+'">'+controls[r.id][0]+' &rsaquo;</button>').join('')||'No local flags')+'</div><div id="explain" aria-live="polite"></div>')+
 make('04 &nbsp; / &nbsp; PACKAGE LEDGER',audit);
 function inspect(index){
  const x=events[index], c=controls[x.id];
  for(const b of host.querySelectorAll('[data-event]'))b.setAttribute('aria-pressed',String(Number(b.dataset.event)===index));
  $('explain').innerHTML='<b>'+esc(run.run)+' / '+esc(x.id)+' / '+labels[x.state]+'</b><p>'+esc(x.note)+'</p>'+(c?'<b>'+c[2]+'</b> &middot; '+c[4]:'')
 }
 host.onclick=e=>{const b=e.target.closest('[data-event]');if(b)inspect(Number(b.dataset.event))};
 if(events.length)inspect(events.indexOf(flags[0]||events[0]));
 else host.hidden=true;
 $('skip').onclick=()=>$('actions').scrollIntoView();
 const rain=$('rain'), ctx=rain.getContext('2d');
 if(!ctx)return;
 let frame=0;
 function draw(){
  if(document.hidden||scrollY>900)return;
  ctx.fillStyle='#040d12';ctx.fillRect(0,0,1120,300);
  for(let j=0;j<92;j++){
   const y=(frame*(1+j%4)+j*139)%460;
   for(let k=0;k<13;k++){
    ctx.fillStyle='rgba(52,255,180,'+((13-k)*.035)+')';
    ctx.fillText('01AB789DEF'[(j*11+k+Math.floor(frame/9))%10],j*13,y-k*13);
   }
  }
  frame++;
 }
 let timer;
 $('motion').onclick=()=>{
  if(timer){clearInterval(timer);timer=null}else timer=setInterval(draw,80);
  $('motion').textContent=timer?'Pause rain':'Start rain'
 };
 draw();
 if(!matchMedia('(prefers-reduced-motion: reduce)').matches)$('motion').click();
}
function policyMap(){
 const groups=new Map();
 for(const x of records){
  if(!groups.has(x.source))groups.set(x.source,new Map());
  groups.get(x.source).set(x.id,x)
 }
 $('byScope').innerHTML=groups.size?'<summary>Evidence by scope / '+groups.size+' groups &middot; '+records.length+' records</summary><p>Unsubmitted topics are listed for follow-up. Confirm which ones apply to each scope.</p>'+Array.from(groups,([scope,g])=>{
  const missing=Object.keys(questions).filter(k=>!g.has(k));
  const n=s=>Array.from(g.values()).filter(x=>x.state===s).length;
  return '<p><b>'+esc(scope)+'</b> / '+n('reported')+' reported / '+n('review')+' review / '+(n('stale')+n('unknown'))+' gaps / '+missing.length+' unsupplied<br>'+missing.map(k=>controls[k][0]).join(', ')+'</p>'
 }).join(''):'';
 $('byScope').hidden=!groups.size
}
