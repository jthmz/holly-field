const speaker=hollyPlayer(__BANK__,s=>{
 $('brief').textContent=s==='speaking'?'Stop voice':s==='blocked'?'Retry voice':'Hear Holly';
 if(s==='blocked')msg('Allow audio for this tab and press Retry voice.');
 document.body.classList.toggle('speaking',s==='speaking')
});
$('brief').onclick=()=>{
 if(speaker.busy){speaker.stop();return}
 const reviews=lastRows.filter(x=>x.state==='review');
 const specific=reviews.filter(x=>!x.key).map(x=>x.id);
 const words=['field',...specific.slice(0,2)];
 if(specific.length>2)words.push('more');
 if(reviews.some(x=>x.key))words.push('policy');
 if(!reviews.length)words.push('empty');
 if(lastRows.some(x=>['unknown','stale'].includes(x.state)))words.push('gap');
 speaker.play(words)
};
