'use strict';
const run=__RUN__, $=id=>document.getElementById(id);
const esc=v=>String(v).replace(/[<>&"']/g,c=>({'<':'&lt;','>':'&gt;','&':'&amp;','"':'&quot;',"'":'&#39;'}[c]));
const labels={observed:'Observed',review:'Review',unknown:'No evidence',reported:'Reported',stale:'Out of date'};
const controls={
 auto:['Network time','8.4','Endpoint team','Unreliable time complicates event correlation.','Verify the intended time service and check synchronization.'],
 audit:['Audit service','8.2','Security team','An absent audit trail can delay response.','Confirm that the required event types are collected.'],
 space:['Log storage space','8.3','Operations team','An exhausted volume could interrupt event collection.','Check retention and reserve space. Holly flags less than 10% available as a local warning.'],
 mac:['Mandatory access controls','4.1','Endpoint team','Unverified application restrictions limit assurance.','Verify applicable profiles and enforcement against the endpoint baseline.'],
 lock:['Session lock','4.3','Endpoint team','An unattended session may remain accessible.','Confirm the session lock and idle timeout with the administrator.'],
 patch:['Maintenance timer','4.1','Endpoint team','A timer alone cannot demonstrate patch status.','Confirm the approved update process with system owners.'],
 forward:['IPv4 forwarding','4.1','Network team','Unexpected routing can conflict with workstation policy.','Verify routing intent and approved exceptions such as containers or VPN use.'],
 journal:['Journal storage','8.3','Security team','Temporary logs may not survive a restart.','Review log retention and any off-device logging requirements.'],
 traffic:['Interface volume','Context','Network team','Short samples illustrate activity only.','Compare with the typical load over a longer period.'],
 packets:['Packet counters','Context','Network team','Virtual interfaces affect aggregate totals.','Correlate with an authorized service dashboard.'],
 rxerr:['Receive errors','Context','Network team','Some traffic may require retries.','Compare the trend with approved adapter and switch telemetry.'],
 txerr:['Transmit errors','Context','Network team','Outbound traffic may need retries.','Check adapter health and recent link transitions.'],
 drops:['Local packet drops','Context','Network team','Drops can have normal causes including policy and resource limits.','Compare longer observations with the expected workload before attributing cause.'],
 access:['Access approvals','6.1','Identity team','Untracked grants complicate access reviews.','Reconcile approved access requests and assigned roles.'],
 offboard:['Revocation process','6.2','Identity team','Stale entitlements can outlive a role.','Record revocation ownership and review deprovisioning evidence.'],
 remote:['Remote access MFA','6.4','Identity team','Single-factor remote access increases account risk.','Validate MFA policy and documented exceptions.'],
 recovery:['Recovery data protection','11.3','Operations team','Inadequate protection can undermine recovery.','Verify access restrictions and retention for recovery data.'],
 lifecycle:['Network maintenance','12.1','Network team','Unreviewed lifecycle status can leave support gaps.','Reconcile maintenance dates with vendor support records.'],
 config:['Configuration control','4.2','Network team','Undocumented changes can introduce service drift.','Confirm versioned baselines, review records and exception owners.'],
 loggingplan:['Log governance','8.1','Security team','Missing retention rules can limit incident review.','Document log sources, retention periods and owners.'],
 recoveryplan:['Recovery planning','11.1','Operations team','Undocumented recovery paths can prolong outages.','Confirm recovery priorities, contacts and exercise records.'],
 link:['Connection type','4.1','Network team','A missing link makes other measurements inconclusive.','Confirm the active connection in the operating system and repeat the reading.'],
 ip:['Address assignment','4.1','Network team','An endpoint without an address may be unable to reach approved services.','Confirm the expected addressing method and lease with the network administrator.'],
 route:['Default route','4.1','Network team','A missing route can interrupt access beyond the local link.','Check the approved routing policy, including any VPN route tables.'],
 dns:['Resolver setup','4.1','Network team','Missing resolver configuration can interrupt name-based services.','Confirm the approved resolver source with the administrator and repeat the check.'],
 time:['Time synchronization','8.4','Endpoint team','Inconsistent timestamps complicate log correlation and certificate checks.','Verify the clock against an approved time source. Repeat the check after synchronization.'],
 tcp:['TCP listener scope','4.8','Endpoint team','Bindings beyond loopback may be intentional for shared services. External access depends on network and host controls.','Match services to approved business needs. Confirm access restrictions before changing any service.'],
 fw:['Host firewall','4.5','Endpoint team','If other controls do not filter inbound traffic, unwanted connections may reach local services.','Check the effective inbound policy and approved exceptions. Protect required services before changing firewall settings.'],
 log:['Local logging','8.2','Endpoint team','Missing logs can delay incident investigation.','Confirm event collection, retention and access with the assigned owner.'],
 segmentation:['Guest separation','12.2','Network team','Guest access to business resources may exceed intended boundaries.','Review approved cross-zone access and document necessary exceptions.'],
 diagram:['Network diagram','12.4','Network team','Outdated diagrams slow response and change reviews.','Reconcile the current VLAN and trust-zone diagram with approved changes.'],
 management:['Management access','12.3','Network team','An unmanaged administration path weakens change controls.','Document approved management channels and restrict administration to authorized roles.'],
 mfa:['Admin MFA','6.5','Identity team','Single-factor administrator access increases account takeover risk.','Verify administrator MFA enrollment and document any approved exception.'],
 logging:['Audit logs','8.2','Security team','Missing network audit records can delay incident response.','Confirm collection for the stated scope and retain a dated evidence reference.'],
 backup:['Config backup','11.2','Operations team','Missing recovery copies can lengthen outages.','Confirm scheduled protected backups and document a recent recovery test.']
};
const questions={segmentation:'Is guest access separated from internal resources by documented policy?',diagram:'Does the current diagram cover the zones and VLANs in scope?',management:'Are management channels restricted and documented?',mfa:'Is MFA required for administrator accounts?',logging:'Are audit events collected for this scope?',backup:'Are configuration backups automated?'};
const head='control,scope,answer,evidence,reviewed';
Object.assign(questions,{
 access:'Is access granted through an approved, recorded process?',
 offboard:'Is access removed after a role change or departure?',
 remote:'Is MFA required for remote network access?',
 recovery:'Is recovery data protected by documented access controls?',
 lifecycle:'Are network systems within supported maintenance windows?',
 config:'Is an approved network configuration baseline maintained?',
 loggingplan:'Does a current audit logging policy identify owners and retention?',
 recoveryplan:'Is there a current documented recovery plan?'
});
controls.assets=["Asset ownership", "Owner review", "Operations team", "Unconfirmed asset ownership limits assurance for this scope.", "Reconcile asset records with department owners."];
questions.assets="Does each managed asset have a current owner?";
controls.retire=["Retired devices", "Owner review", "Operations team", "Unconfirmed retired devices limits assurance for this scope.", "Check the retirement register and disposal receipts."];
questions.retire="Is disposal evidence retained for retired equipment?";
controls.software=["Software inventory", "Owner review", "Endpoint team", "Unconfirmed software inventory limits assurance for this scope.", "Compare the signed register and the latest inventory summary."];
questions.software="Is the application register reconciled with approved software?";
controls.exceptions=["Policy exceptions", "Owner review", "Security team", "Unconfirmed policy exceptions limits assurance for this scope.", "Review exception approvals and expiry dates."];
questions.exceptions="Do approved exceptions have expiration dates and owners?";
controls.changes=["Change approval", "Owner review", "Operations team", "Unconfirmed change approval limits assurance for this scope.", "Confirm change tickets identify a recovery path."];
questions.changes="Do recent changes include rollback instructions?";
controls.privilege=["Privileged access", "Owner review", "Identity team", "Unconfirmed privileged access limits assurance for this scope.", "Request a dated entitlement review."];
questions.privilege="Are privileged assignments periodically reviewed?";
controls.serviceids=["Service accounts", "Owner review", "Identity team", "Unconfirmed service accounts limits assurance for this scope.", "Match service identities to current owners."];
questions.serviceids="Are service accounts assigned accountable owners?";
controls.vendor=["Vendor access", "Owner review", "Identity team", "Unconfirmed vendor access limits assurance for this scope.", "Reconcile contracts with approved access windows."];
questions.vendor="Does vendor access have a documented end date?";
controls.enrollment=["Device enrollment", "Owner review", "Endpoint team", "Unconfirmed device enrollment limits assurance for this scope.", "Review enrollment policy and exception coverage."];
questions.enrollment="Is device enrollment required by policy?";
controls.encryption=["Storage protection", "Owner review", "Endpoint team", "Unconfirmed storage protection limits assurance for this scope.", "Compare management summaries with encryption requirements."];
questions.encryption="Is encryption status recorded for managed devices?";
controls.keys=["Recovery custody", "Owner review", "Security team", "Unconfirmed recovery custody limits assurance for this scope.", "Verify the custody record without collecting secrets."];
questions.keys="Is custody of recovery material documented?";
controls.restore=["Restore exercise", "Owner review", "Operations team", "Unconfirmed restore exercise limits assurance for this scope.", "Request a restore exercise outcome and outstanding actions."];
questions.restore="Is there a dated successful restore exercise?";
controls.retention=["Retention schedule", "Owner review", "Security team", "Unconfirmed retention schedule limits assurance for this scope.", "Review retention schedules against policy."];
questions.retention="Are audit retention periods defined and reviewed?";
controls.alerts=["Alert routing", "Owner review", "Security team", "Unconfirmed alert routing limits assurance for this scope.", "Request a dated notification receipt."];
questions.alerts="Has alert delivery to the on-call team been confirmed?";
controls.response=["Incident contacts", "Owner review", "Security team", "Unconfirmed incident contacts limits assurance for this scope.", "Review the approved escalation roster."];
questions.response="Are incident contacts and escalation roles current?";
controls.exercise=["Response rehearsal", "Owner review", "Security team", "Unconfirmed response rehearsal limits assurance for this scope.", "Review exercise outcomes and action owners."];
questions.exercise="Has a response exercise been documented?";
controls.zones=["Zone ownership", "Owner review", "Network team", "Unconfirmed zone ownership limits assurance for this scope.", "Reconcile the approved zone register with current owners."];
questions.zones="Do network zones have designated accountable owners?";
controls.rules=["Policy recertification", "Owner review", "Network team", "Unconfirmed policy recertification limits assurance for this scope.", "Check dated approvals for policy exceptions."];
questions.rules="Do inter-zone policy exceptions have current approval?";
controls.remoteplan=["Remote access review", "Owner review", "Network team", "Unconfirmed remote access review limits assurance for this scope.", "Review an approved disconnect test record."];
questions.remoteplan="Is remote access termination documented and tested?";
controls.continuity=["Continuity planning", "Owner review", "Operations team", "Unconfirmed continuity planning limits assurance for this scope.", "Match agreed objectives to recovery exercise results."];
questions.continuity="Have business recovery objectives been validated?";
function topic(cis){if(cis==='Owner review')return cis;return cis==='Context'?'Link context':'CIS '+cis}
let records=[],previous=null,bound='',lastRows=[];
const reference=()=>[$('site').value.trim(),$('auth').value.trim()].join('|');
const alias=/^[a-zA-Z0-9][a-zA-Z0-9_. -]{0,37}$/;
function validRef(){
 if(![$('site'),$('auth')].every(e=>alias.test(e.value.trim())))throw Error('Enter a site alias and authorization reference first. Use letters, numbers, dots, spaces, dashes or underscores.');
 return reference()
}
function csvRows(text){
 const lines=text.replace(/^\uFEFF/,'').trim().split(/\r?\n/);
 if(lines.shift()!==head||!lines.length||lines.length>2000)throw Error('Use the blank CSV with 1 to 2000 data rows.');
 const seen=new Set();
 return lines.map((line,i)=>{
  const fail=()=>{throw Error('Check row '+(i+2)+'. Use a unique control and scope, an answer, a reference and YYYY-MM-DD. No free text or extra columns.')};
  const cells=line.split(',').map(x=>x.trim().replace(/^"([^"]*)"$/,'$1'));
  let [id,scope,answer,ref,day]=cells;
  if(cells.length!==5||!Object.hasOwn(questions,id)||!alias.test(scope)||!['yes','no','unknown'].includes(answer))fail();
  scope=scope.toUpperCase();
  const key=id+'@'+scope;
  if(seen.has(key))fail();
  seen.add(key);
  if(answer!=='unknown'&&(!alias.test(ref)||!day))fail();
  if(ref&&!alias.test(ref))fail();
  if(day&&(!/^\d{4}-\d\d-\d\d$/.test(day)||!Number.isFinite(Date.parse(day))||new Date(day).toISOString().slice(0,10)!==day||day>new Date().toISOString().slice(0,10)))fail();
  const stale=day&&Date.now()-Date.parse(day)>=91*86400000;
  return {id,key,source:scope,state:answer==='unknown'?'unknown':stale?'stale':answer==='yes'?'reported':'review',note:[answer==='unknown'?'No determination':answer==='yes'?'Owner reports yes':'Owner reports no',ref,day].filter(Boolean).join(' / ')}
 })
}
function save(name,type,s){
 const a=document.createElement('a');a.download='Holly-'+run.run+'-'+name;a.href=URL.createObjectURL(new Blob([s],{type}));a.click();setTimeout(()=>URL.revokeObjectURL(a.href),4000)
}
function msg(value){$('notice').textContent=value}
const keyOf=x=>x.key||x.id;
function delta(row){
 if(!previous)return '';
 const old=previous.get(keyOf(row));
 return old===undefined?'New evidence':old===row.state?'Unchanged':'Previously '+labels[old].toLowerCase()
}
function table(rows){
 return rows.map(r=>'<div class="row"><div><b>'+controls[r.id][0]+'</b><small>'+esc(r.source)+' / '+topic(controls[r.id][1])+'</small></div><p>'+esc(r.note)+'</p><div><strong class="'+r.state+'">'+labels[r.state]+'</strong><small>'+delta(r)+'</small></div></div>').join('')
}
function render(){
 const site=$('site').value.trim(),auth=$('auth').value.trim(),pc=run.platform==='Darwin'?'Mac':'Linux';
 const covered=new Set(records.map(x=>x.id));
 const missing=Object.keys(questions).filter(x=>!covered.has(x));
 const all=lastRows=[...run.rows,...records],active=all.filter(r=>r.state==='review'),gaps=all.filter(x=>['unknown','stale'].includes(x.state)).length;
 policyMap();
 const currentKeys=new Set(all.map(keyOf));
 const before=previous?Array.from(previous.keys()).filter(k=>!currentKeys.has(k)).length:0;
 const unavailable=run.rows.filter(x=>x.state==='unknown').length;
 $('scope').textContent='CONFIDENTIAL   /   '+(run.platform==='Worksheet'?'OWNER RECORDS':pc.toUpperCase()+' ENDPOINT')+'   /   '+run.run;
 $('heading').textContent=site|| (run.platform==='Worksheet'?'Network policy review':pc+(run.receipt?' run receipt':' field review'));
 $('sign').textContent=(auth&&site?'Authorization reference '+auth+' supplied by the operator. Verify scope before delivery.':'Internal draft. No client authorization reference recorded.')+(previous?' Compared with '+previous.run+'. '+before+' earlier records absent, with no closure inferred.':'');
 $('summary').textContent=(active.length?active.length+' item'+(active.length===1?' needs':'s need')+' review. Start with '+controls[active[0].id][0].toLowerCase().replace('tcp','TCP').replace('ipv4','IPv4').replace('mfa','MFA')+'.':'No action flags in the available evidence.')+' '+(records.length?'Policy records reflect the owner’s assessment.':'Network policy remains unassessed.')+(gaps?' Resolve missing evidence before drawing conclusions.':'');
 $('stamp').textContent=run.finished.replace('T',' ').replace('+00:00',' UTC')+(run.rows.length?'   /   '+run.elapsed+' ms':'');
 $('metrics').innerHTML=[[run.rows.length,'Completed / '+(run.rows.length-unavailable)+' with evidence'],[active.length,'Review items'],[gaps,'Evidence gaps'],[covered.size+'/'+Object.keys(questions).length,'Policy topics supplied']].map(([v,l])=>'<div><b>'+v+'</b><span>'+l+'</span></div>').join('');
 $('tasks').innerHTML=active.map(x=>{
   const c=controls[x.id];
   return '<article><small>'+esc(keyOf(x))+' / '+topic(c[1])+'</small><h3>'+c[0]+'</h3><p>'+esc(x.note)+'</p><p>'+c[3]+'</p><b>'+c[2]+'</b><p>'+c[4]+'</p></article>'
 }).join('')||'<p>No current review flags. Check the unassessed areas below.</p>';
 $('bounds').textContent='Coverage limits. '+(gaps?gaps+(gaps===1?' reading is':' readings are')+' unavailable or outdated. ':'')+(missing.length?'No records for '+missing.length+' policy topics. See the worksheet for details'+'. ':'')+'This is a point-in-time evidence review. It does not establish network security or constitute a penetration test.';
 $('observations').innerHTML=table(run.rows)||'<p>No endpoint snapshot in this worksheet.</p>';
 $('policies').innerHTML=table(records)||'<p>No owner records attached. Segmentation, management access, admin MFA, diagrams, audit logging and backups remain unverified.</p>';
 $('foot').textContent='FIELD '+run.version+' / '+run.run;
 $('csv').disabled=!active.length;
 $('clear').disabled=!records.length&&!previous;
 $('site').readOnly=$('auth').readOnly=!!bound;
}
$('guide').innerHTML=Object.entries(questions).map(([k,q])=>'<p><code>'+k+'</code> '+q+'</p>').join('');
$('print').onclick=$('again').onclick=()=>window.print();
$('site').oninput=$('auth').oninput=render;
$('template').onclick=()=>save('network.csv','text/csv',head+'\r\n'+Object.keys(questions).map(k=>k+',SITE,unknown,,').join('\r\n'));
$('add').onclick=()=>{try{validRef();$('attach').click()}catch(e){msg(e.message);$('format').open=true}};
$('prev').onclick=()=>{try{validRef();$('prior').click()}catch(e){msg(e.message)}};
$('clear').onclick=()=>{records=[];previous=null;bound='';msg('Removed owner records and comparison.');render()};
async function load(input,isCSV){
 const file=input.files[0];input.value='';if(!file)return;
 try{
  const ref=validRef();
  if(file.size>2400000)throw Error('File too large. Choose the Holly export or worksheet.');
  const t=await file.text();
  if(ref!==validRef())throw Error('Site changed. Select the file again.');
  if(isCSV){
   const rows=csvRows(t);records=rows;msg('Loaded '+rows.length+' owner records. Clear them before changing site.');
  }else{
   let old;try{old=JSON.parse(t)}catch(e){throw Error('Choose a prior Holly evidence JSON file.')}
   if(old?.schema!=='holly-field/1'||old.reference!==ref||old.platform!==run.platform||!Array.isArray(old.rows)||old.rows.length>2021||!(/^[A-Z0-9]{10}$/.test(old.run))||old.run===run.run||!(Date.parse(old.finished)<Date.parse(run.finished)))throw Error('Choose an earlier run for the same site, authorization and platform.');
   const m=new Map();
   for(const row of old.rows){
    if(!row||typeof row.id!=='string'||!Object.hasOwn(controls,row.id)||!Object.hasOwn(labels,row.state)||typeof row.state!=='string'||typeof keyOf(row)!=='string'||keyOf(row).split('@')[0]!==row.id||m.has(keyOf(row)))throw Error('Invalid comparison records.');
    m.set(keyOf(row),row.state)
   }
   m.run=old.run;previous=m;msg('Prior statuses loaded. Confirm the endpoint and scope match before interpreting changes.');
  }
  bound=ref;render();
 }catch(e){msg(e.message)}
}
$('attach').onchange=()=>load($('attach'),true);
$('prior').onchange=()=>load($('prior'),false);
$('save').onclick=()=>{save('evidence.json','application/json',JSON.stringify({...run,schema:'holly-field/1',reference:reference(),rows:lastRows,exported:new Date().toISOString()},null,2));msg('Evidence exported. Retests require the same site alias and authorization reference.');};
$('csv').onclick=()=>{
 const q=s=>'"'+String(s).replaceAll('"','""')+'"';
 const lines=lastRows.filter(x=>x.state==='review').map(x=>{
 const [title,cis,owner,impact,fix]=controls[x.id];
 return [title,'Info','Open',x.key?'Owner policy / '+x.source:'Local endpoint',run.run+' / '+topic(cis)+' / '+x.note,impact,fix,owner,'',''].map(q).join(',')
 });
 save('actions.csv','text/csv','title,severity,status,area,evidence,impact,fix,owner,due,retest\r\n'+lines.join('\r\n'))
};
render();

deck();
if(run.receipt)$('limits').textContent='Outcome receipt only. The original private report and raw measurement details remain on the endpoint. No live testing is taking place here.';
