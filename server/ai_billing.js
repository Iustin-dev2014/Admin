const period=document.getElementById('period'),notice=document.getElementById('notice');
const money=v=>new Intl.NumberFormat('en-US',{style:'currency',currency:'USD'}).format(Math.max(0,Number(v||0))/100);
const fmt=v=>new Intl.NumberFormat('ro-RO').format(Number(v||0));
async function call(url,body){const r=await fetch(url,{method:body?'POST':'GET',headers:{'Content-Type':'application/json','X-UMN-AI-CSRF':window.UMN_AI_CSRF||''},body:body?JSON.stringify(body):undefined,cache:'no-store'});const d=await r.json();if(!r.ok||d.ok===false)throw Error(d.error||'Solicitarea a eșuat.');return d}
function metric(label,used,limit,unit){const card=document.createElement('div');card.className='metric';const name=document.createElement('span');name.className='muted';name.textContent=label;const value=document.createElement('strong');value.textContent=limit===null?fmt(used):fmt(used)+' / '+fmt(limit);const small=document.createElement('span');small.className='muted';small.textContent=unit;card.append(name,value,small);if(limit!==null){const bar=document.createElement('div');bar.className='bar';const fill=document.createElement('i');fill.style.width=(limit>0?Math.min(100,Number(used||0)/limit*100):0)+'%';bar.append(fill);card.append(bar)}return card}
function cell(row,value){const td=document.createElement('td');td.textContent=String(value===undefined||value===null?'—':value);row.append(td)}
function render(u){
 const credits=u.credits||{},used=u.used||{},limits=u.limits||{};
 document.getElementById('freeCredits').textContent=money(credits.free_monthly_minor);
 document.getElementById('freeReset').textContent='Disponibil acum: '+money(credits.free_remaining_minor)+' · reset '+new Date(u.reset_at).toLocaleString('ro-RO');
 document.getElementById('paidCredits').textContent=money(Math.max(0,Number(credits.purchased_balance_minor||0)-Number(credits.purchased_reserved_minor||0)));
 document.getElementById('totalCredits').textContent=money(credits.total_remaining_minor);
 document.getElementById('spentCredits').textContent=money(credits.paid_spent_this_month_minor);
 document.getElementById('periodMeta').textContent='Perioadă '+u.period+' · resetare '+new Date(u.reset_at).toLocaleString('ro-RO');
 const m=document.getElementById('metrics');m.replaceChildren(
 metric('Mesaje',used.messages,limits.messages,'mesaje · gratuit '+fmt((u.free_limits||{}).messages||0)),
 metric('Tokenuri totale',used.tokens,limits.tokens,'input '+fmt(used.input_tokens)+' · output '+fmt(used.output_tokens)),
 metric('Procesare',Math.round(used.processing_seconds/60*10)/10,Math.round(limits.processing_seconds/60),'minute'),
 metric('CPU gateway',used.cpu_seconds,null,'secunde CPU Python · nu include llama-server'),
 metric('RAM gateway peak',used.ram_peak_mb,null,'MB RSS maxim proces Admin'));
 const d=document.getElementById('daily');d.replaceChildren();const max={messages:1,tokens:1,processing_seconds:1};for(const x of u.daily||[])for(const k of Object.keys(max))max[k]=Math.max(max[k],Number(x[k]||0));
 for(const day of u.daily||[]){const row=document.createElement('div');row.className='daily';const date=document.createElement('strong');date.textContent=day.date;row.append(date);const bars=document.createElement('div');bars.className='dailybars';for(const [key,label] of [['messages','Mesaje'],['tokens','Tokenuri'],['processing_seconds','Procesare']]){const line=document.createElement('div');line.className='dailyline';const name=document.createElement('span');name.textContent=label;const track=document.createElement('div');track.className='mini';const fill=document.createElement('i');fill.style.width=Math.min(100,Number(day[key]||0)/max[key]*100)+'%';track.append(fill);const amount=document.createElement('span');amount.textContent=fmt(day[key]);line.append(name,track,amount);bars.append(line)}row.append(bars);d.append(row)}
 const body=document.getElementById('events');body.replaceChildren();for(const e of u.events||[]){const tr=document.createElement('tr'),t=e.inference_timings||{},lt=t.llama_timings||{};cell(tr,e.at);cell(tr,e.mode);cell(tr,e.provider);cell(tr,fmt(e.input_tokens));cell(tr,fmt(e.output_tokens));cell(tr,Number(e.processing_seconds||0).toFixed(2)+'s');cell(tr,t.first_token_seconds===undefined?'—':Number(t.first_token_seconds).toFixed(2)+'s');cell(tr,lt.prompt_per_second===undefined?'—':Number(lt.prompt_per_second).toFixed(1));cell(tr,lt.predicted_per_second===undefined?'—':Number(lt.predicted_per_second).toFixed(1));cell(tr,t.upstream_connect_seconds===undefined?'—':Number(t.upstream_connect_seconds).toFixed(3)+'s');cell(tr,e.runner);cell(tr,(e.status||'')+(e.error?' · '+e.error:''));body.append(tr)}
}
async function load(){try{const selected=period.value;const d=await call('/api/v1/ai/billing/usage'+(selected?'?period='+encodeURIComponent(selected):''));const u=d.usage;if(Array.isArray(d.recovered_deliveries)&&d.recovered_deliveries.length){notice.textContent='✓ Plata virtuală era înregistrată. Am livrat automat '+(d.recovered_deliveries.reduce((n,x)=>n+Number(x.credits_minor||0),0)/100).toFixed(2)+' USD în credite AI.';}const wanted=selected||u.period;period.replaceChildren();for(const p of u.available_periods||[u.period])period.add(new Option(p,p));period.value=wanted;render(u)}catch(e){notice.textContent='Eroare la încărcarea consumului: '+e.message}}
period.addEventListener('change',load);
document.getElementById('creditAmount').addEventListener('change',()=>{document.getElementById('ronPreview').textContent=(Number(document.getElementById('creditAmount').value)*5/100).toFixed(2)+' RON'});
document.getElementById('buy').addEventListener('click',async()=>{const popup=window.open('about:blank','umn-ai-credit-checkout','popup,width=560,height=780');if(!popup){notice.textContent='Permite ferestrele pop-up pentru Checkout UMN.';return}const button=document.getElementById('buy');button.disabled=true;notice.textContent='Se pregătește checkout-ul securizat…';try{const d=await call('/api/v1/ai/billing/checkout',{credits_minor:Number(document.getElementById('creditAmount').value)});popup.location.replace(d.checkout_url);notice.textContent='Comanda '+d.order_id+' a fost creată. Finalizează plata în fila Checkout.'}catch(e){popup.close();notice.textContent=e.message}finally{button.disabled=false}});
const result=new URLSearchParams(location.search).get('payment');
if(result==='success'){
 const reason=new URLSearchParams(location.search).get('reason');
 notice.textContent='✓ Plata a fost confirmată. Creditele au fost adăugate în cont.'+(reason?' '+reason:'');
}else if(result==='declined'||result==='error'){
 notice.textContent='Plata nu a fost finalizată: '+(new URLSearchParams(location.search).get('reason')||'verifică e-mailul UMN pentru detalii.');
}
load();