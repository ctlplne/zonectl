type Assignment = {Address:string, Name:string, Device:string, Owner:string, Tags?:string}
type Source = {System:string,Location:string, Observed:string, Expires:string, Problem:string}
type Answer = {TTL:number,NegativeTTL?:number,Server:string, Name:string, Type:string, Source:Source, Values:string[], Status:string}
type Lease = {Device:string, Address:string, End:number, State:number}
type Repair = {Name:string,Device:string,Keep:string,Address:string,Steps:{Provider:string,Target:string,Before:string,After:string}[]|null,Blocked?:string}
type Finding = {Address:string,Name:string,Source:string,Problem:string,Action:string}
type Replication = {Primary:string,Secondary:string,Source:Source,Answers:Answer[],Serials:{Zone:string,Primary:number|null,Secondary:number|null}[]}
type OptionSet = Record<string,string>
type PolicyClass = {Name:string,Options:OptionSet}
type KeaStatus={Member:string,Partner:string,Mode:string,Role:string,State:string,LastState:string,InTouch:boolean,Serves?:string[]|null}
type KeaNetwork={Prefix?:string,DDNS?:boolean,HA?:KeaStatus,Leases:Lease[]|null,Relays?:string[],Options?:OptionSet,Classes?:PolicyClass[],Restricts?:string[]}
type InventoryReport = {Checked?:string,Snapshot:{Sampled?:number,DNS?:string,DHCPServer?:string,ZoneUpdates?:boolean,Replication?:Replication,Scope:Record<string,string>,Plan:Assignment[],Sources:Source[],Network:KeaNetwork,Peer?:{Updates?:boolean,Source:Source,Network:KeaNetwork},Answers:Answer[]},Findings:Finding[],Repairs:Repair[]}
const el = (id:string)=>document.getElementById(id)!
const input = (id:string)=>el(id) as HTMLInputElement
let token = ''
let site=''
type SiteEntry={ID:string,Tenant:string,Site:string,Domain:string,View:string,Prefix:string,Zone:string,User:string,Role:string}
let session=0
let current:InventoryReport|undefined
// The server judges by its own clock, and this computer's may be wrong. The time
// in an answer has no fractions, so up to a second is missing from it.
let ahead=1000
const now=()=>Date.now()+ahead
// put changes a text only if it differs, so that nothing is read out again.
const put=(id:string,text:string)=>{const e=el(id);if(e.textContent!==text)e.textContent=text}
// message says what happened. fail does the same for an error, which a screen
// reader announces at once.
let said=0 // counts what this line has said
function show(text:string,bad:boolean){
 said++
 const place=el('message')
 place.setAttribute('aria-live',bad?'assertive':'polite')
 place.classList.toggle('bad',bad)
 place.textContent=text+(place.textContent===text?'\u00a0':'') // The same words again would stay silent.
}
const message=(s:string)=>show(s,false)
// Stale is an answer for a site or person that this page has left meanwhile. It
// is no error, and nobody needs to hear of it.
class Stale extends Error{}
const words=(e:unknown)=>e instanceof Error?e.message:String(e)
function fail(e:unknown,place='message'){
 if(e instanceof Stale)return
 if(place==='message')show(words(e),true)
 else el(place).textContent=words(e)
}
// The server gives up after 45 seconds, and before that it queues for 20.
const patience=75000
// The history of some years takes longer, and it arrives bit by bit.
const longPatience=960000
let known=false // The server has accepted this token before.
const api=async(path:string,body?:BodyInit)=>(await ask(path,body)).data
async function ask(path:string,body?:BodyInit,wait=patience):Promise<{data:any,raw:string}>{
 const started=session
 let res:Response,raw='',skew=NaN
 try{
  res=await fetch('/v1/'+path,{method:body===undefined?'GET':'POST',headers:{Authorization:'Bearer '+token,...(site?{'Zonectl-Site':site}:{})},body,signal:AbortSignal.timeout(wait)})
  skew=Date.parse(res.headers.get('Date')??'')+1000-Date.now()
  raw=await res.text()
 }catch{
  if(started!==session)throw new Stale()
  throw Error('zonectl did not answer. Check the connection to it. If you just sent a change, look at its state before you send it again.')
 }
 if(started!==session)throw new Stale()
 if(!Number.isNaN(skew))ahead=Math.abs(skew)>3000?skew:1000
 let data:unknown
 try{data=JSON.parse(raw)}
 catch{throw Error('The server gave an answer that this page does not understand (HTTP '+res.status+'). Try again, and look at its log if that does not help.')}
 if(res.status===401&&known){
  leave('Your session has ended. Sign in again.')
  throw new Stale()
 }
 if(res.ok&&token)known=true
 if(!res.ok)throw Error(typeof data==='string'?data:'The server refused this (HTTP '+res.status+').')
 return {data,raw}
}
// leave forgets everything about the person who was signed in.
function leave(why:string){
 token=''
 known=false
 site=''
 resetSite()
 clearEstate()
 signedIn('')
 show(why,true)
}
// once does the work of a button and ignores further clicks until it is done.
// Work for a site that this page has left holds up no button of the next one.
let busy=new Set<HTMLElement>()
async function once(button:HTMLElement,work:()=>Promise<unknown>){
 const mine=busy
 if(mine.has(button))return
 mine.add(button)
 button.setAttribute('aria-disabled','true')
 try{await work()}
 catch(e){fail(e)}
 finally{
  mine.delete(button)
  if(mine===busy)button.removeAttribute('aria-disabled')
 }
}
// act sends one action and then shows the new state. work returns the sentence
// for its success. If only the new state cannot be read, the action still
// counts, and nobody waits for a slow list to hear that it worked. If the action
// was refused, the state may have changed before it.
let refreshing=0
function refreshNote(){
 put('refresh-note',refreshing?'Refreshing the page. Details may still show the earlier state.':'')
}
function act(button:HTMLElement,work:()=>Promise<string>,draw:()=>Promise<unknown>=changes){
 const started=session
 return once(button,async()=>{
  let done=''
  try{done=await work()}
  catch(e){
   fail(e)
   if(!(e instanceof Stale))await draw().catch(()=>{})
   return
  }
  // A write can finish long before the read that replaces the old state.
  // A delayed refresh must not overwrite a newer action's message.
  const last=said
  let pending=false
  const soon=setTimeout(()=>{
   if(started!==session)return
   pending=true
   refreshing++
   refreshNote()
   if(last===said)message(done)
  },1000)
  try{await draw();if(started===session&&last===said)message(done)}
  catch(e){if(!(e instanceof Stale))show(done+' This page could not show the new state: '+words(e)+' Choose Reload.',true)}
  finally{
   clearTimeout(soon)
   if(pending&&started===session){refreshing--;refreshNote()}
  }
 })
}
const submitter=(e:SubmitEvent)=>(e.submitter??(e.target as HTMLFormElement).querySelector('button')) as HTMLElement
// content reads a chosen file. An empty one is a mistake, not a request.
async function content(id:string){
 const file=input(id).files?.[0]
 if(!file)throw Error('Choose a file first.')
 const started=session,text=await file.text()
 if(started!==session)throw new Stale()
 if(!text.trim())throw Error(file.name+' is empty.')
 return text
}
function save(name:string,type:string,text:string){
 const a=document.createElement('a')
 a.href=URL.createObjectURL(new Blob([text],{type}))
 a.download=name
 a.click()
 setTimeout(()=>URL.revokeObjectURL(a.href),10000) // Some browsers still read it for a moment.
}
// A part that scrolls sideways must be within reach of the keyboard.
function reach(place:HTMLElement){
 if(place.scrollWidth>place.clientWidth+1){place.tabIndex=0;place.setAttribute('role','group');place.setAttribute('aria-label','Wide table, scrolls sideways')}
 else for(const name of ['tabindex','role','aria-label'])place.removeAttribute(name)
}
const widths=new ResizeObserver(list=>list.forEach(x=>reach(x.target as HTMLElement)))
function scrolls(place:HTMLElement){
 place.classList.add('scroll')
 widths.observe(place)
}
function table(id:string,headers:string[],rows:string[][]){
 const t=document.createElement('table')
 const h=t.createTHead().insertRow()
 for(const v of headers){const th=document.createElement('th');th.scope='col';th.textContent=v;h.append(th)}
 const b=t.createTBody()
 for(const row of rows){const r=b.insertRow();for(const v of row)r.insertCell().textContent=v}
 el(id).replaceChildren(t)
 scrolls(el(id))
}
const fresh=(x:Source)=>!x.Problem&&!x.Observed?.startsWith('0001-')&&Date.parse(x.Observed)<=now()&&Date.parse(x.Expires)>now()
// button makes a button of a list. The same button stands at every entry, so a
// screen reader also reads the title of its entry.
function button(label:string,about:HTMLElement|undefined,run:(b:HTMLButtonElement)=>unknown){
 const b=document.createElement('button')
 b.type='button'
 b.textContent=label
 if(about?.id)b.setAttribute('aria-describedby',about.id)
 b.onclick=()=>void run(b)
 return b
}
// remember keeps the entries of a list open or closed while it is drawn again.
// An entry where a person can newly act opens by itself.
function remember(place:HTMLElement){
 const before=new Map([...place.querySelectorAll<HTMLDetailsElement>('details[id]')].map(d=>[d.id,{open:d.open,may:d.dataset.may??''}]))
 return (d:HTMLDetailsElement,may='')=>{
  const was=before.get(d.id)
  d.dataset.may=may
  d.open=was&&was.may===may?was.open:!!may||!!was?.open
 }
}
// Text that someone is typing while a list is drawn again must survive it.
const drafts=new Map<string,string>()
function textField(label:string,key:string){
 const field=document.createElement('input')
 field.dataset.draft=key
 field.value=drafts.get(key)??''
 field.oninput=()=>drafts.set(key,field.value)
 field.required=true
 field.autocomplete='off'
 const wrap=document.createElement('label')
 wrap.textContent=label+' '
 wrap.append(field)
 return {field,wrap}
}
// keepFocus remembers where the keyboard is before a list is drawn again. The
// same control gets it back, or else the title of its entry, so that nobody has
// to start again at the top of the page.
function keepFocus(){
 const old=document.activeElement as HTMLElement|null,home=old?.closest<HTMLElement>('details[id],section[id]')?.id
 if(!old||!home)return ()=>{}
 const mark=(x:HTMLElement)=>x.dataset.draft??x.tagName+' '+x.textContent
 const want=mark(old),at=old instanceof HTMLInputElement&&old.dataset.draft?old.selectionStart:null
 return ()=>{
  const place=document.getElementById(home)
  if(old.isConnected||!place||document.activeElement&&document.activeElement!==document.body)return
  const same=[...place.querySelectorAll<HTMLElement>(old.tagName)].find(x=>mark(x)===want)
  if(same instanceof HTMLInputElement&&at!==null){same.focus();same.setSelectionRange(at,at);return}
  const next=same??place.querySelector<HTMLElement>('summary,h2')
  if(next?.tagName==='H2')next.tabIndex=-1
  next?.focus()
 }
}
// pages draws the first rows of a list and a button for the next ones. Whoever
// approves a long list must be able to read all of it, so it reports when that
// is done. A list that is drawn again shows as much as before.
const pageRows=500
const pageSizes=new Map<string,number>()
function pages<T>(id:string,head:string[],items:T[],cells:(x:T)=>string[],read:(all:boolean)=>void=()=>{},add:(row:HTMLTableRowElement,x:T)=>void=()=>{}){
 let shown=Math.min(items.length,pageSizes.get(id)??pageRows)
 table(id,head,items.slice(0,shown).map(cells))
 const body=el(id).querySelector('tbody')!
 items.slice(0,shown).forEach((x,i)=>add(body.rows[i],x))
 read(shown===items.length)
 if(shown===items.length)return
 const label=()=>'Show '+Math.min(pageRows,items.length-shown)+' more of '+items.length
 const more=button(label(),undefined,()=>{
  for(const x of items.slice(shown,shown+pageRows)){const r=body.insertRow();for(const v of cells(x))r.insertCell().textContent=v;add(r,x)}
  shown=Math.min(items.length,shown+pageRows)
  pageSizes.set(id,shown)
  if(shown<items.length)more.textContent=label();else more.remove()
  read(shown===items.length)
 })
 el(id).append(more)
}
type ViewResult={Name:string,Owner:string,Expected:string,Authority:Answer,Resolver:Answer,Explanation:string,RecheckAfter?:string}
let views:ViewResult[]=[]
function drawViews(){
 const answer=(a:Answer)=>a.Source.Problem||((a.Values?.join(', ')||(a.Status==='NOERROR'?'No data':a.Status))+' · '+(a.NegativeTTL??a.TTL)+' s')
 table('viewResults',['View and name','Expected','Authoritative','Recursive','Next action'], views.map(v=>[
  v.Name+'\n'+v.Owner,v.Expected,answer(v.Authority),answer(v.Resolver),
  !fresh(v.Authority.Source)||!fresh(v.Resolver.Source)?'Repeat the check. An observation is missing or expired.':v.Explanation+(v.RecheckAfter?'\nRecheck after '+v.RecheckAfter:'')
 ]))
}
// phase changes when something on this page becomes true, or stops being true,
// only because time goes by.
function phase(){
 if(!current)return ''
 const s=current.Snapshot,answers=[...(s.Answers??[]),...(s.Replication?.Answers??[]),...views.flatMap(v=>[v.Authority,v.Resolver])]
 const sources=[...(s.Sources??[]),s.Peer?.Source,s.Replication?.Source,...answers.map(a=>a.Source)]
 return sources.map(x=>x&&fresh(x)?1:0).join('')+' '+(s.Network.Leases??[]).filter(l=>l.End*1000>now()).length
}
let drawnPhase=''
// The complete answer can be very long, so it is written out only when wanted.
const rawPanel=el('raw').parentElement as HTMLDetailsElement
function drawRaw(){if(current&&rawPanel.open)put('raw',JSON.stringify(current.Snapshot,null,2))}
rawPanel.ontoggle=drawRaw
function findingCount(report:InventoryReport){
 const count=report.Findings.length
 const unavailable=report.Findings.filter(f=>f.Problem.startsWith('Unavailable or expired.')||f.Problem==='Answer unavailable or expired').length
 const checked=report.Checked?' ('+report.Checked+')':''
 const reminder=unavailable?' '+unavailable+(unavailable===1?' concerns an unavailable or expired observation.':' concern unavailable or expired observations.')+' Compare the plan again for current data.':''
 return count+(count===1?' finding':' findings')+' at last check'+checked+'.'+reminder
}
function reading(s:InventoryReport['Snapshot'],name:string){
 const sources=(s.Sources??[]).filter(x=>x.System===name)
 return sources.length===1&&sources[0].Location===s.Scope.Site+'/'+s.Scope.View&&fresh(sources[0])
}
function currentLeases(report:InventoryReport){
 const s=report.Snapshot,dhcp=s.DHCPServer??'Kea'
 return Array.isArray(s.Network.Leases)&&!!s.Scope.Prefix&&s.Network.Prefix===s.Scope.Prefix&&
  reading(s,dhcp+' subnet')&&reading(s,dhcp+' leases')&&
  (!s.Peer&&!s.Network.HA||!!s.Peer&&fresh(s.Peer.Source)&&!report.Findings.some(x=>x.Source==='Kea peer'))
}
function render(){
 if(!current)return
 drawnPhase=phase()
 if(views.length)drawViews()
 const {Snapshot:s,Findings:issues}=current
 const site=s.Scope,dhcp=s.DHCPServer??'Kea'
 const dns=s.DNS??'PowerDNS',leasesKnown=currentLeases(current)
 const zonesKnown=!!site.Zone&&!!site.Reverse&&[site.Zone,site.Reverse].every(zone=>reading(s,dns+' '+zone))
 const warning=!leasesKnown||!zonesKnown?' Some readings are unconfirmed. Refresh the affected sources before acting.':''
 put('findings-note',findingCount(current)+warning+' Overview counts findings when observations were saved. An export checks DNS and DHCP again against the saved plan.')
 el('scope').textContent=[site.Tenant,site.Site,site.View,site.Prefix].join(' / ')
 drawRaw()
 el('sources').replaceChildren(...(s.Sources??[]).map(x=>{
  const node=document.createElement('span')
  node.textContent=x.System+' · '+(x.Problem|| (fresh(x)?'Observed':'Expired'))
  if(!fresh(x))node.className='bad'
  return node
 }))
 el('dynamic').hidden=!s.Network.DDNS
 if(s.Network.DDNS){
  const active=(s.Sources??[]).some(x=>x.System===dhcp+' subnet'&&fresh(x))
  el('dynamic-status').textContent=active?dhcp+' has dynamic DNS enabled. Static device changes are blocked.':'The last check found dynamic DNS enabled. Refresh the subnet before acting.'
 }
 const pair=s.Peer
 el('kea-pair').hidden=!pair&&!s.Network.HA
 if(pair||s.Network.HA){
  const issue=issues.find(x=>x.Source==='Kea peer')
  const live=pair&&fresh(pair.Source)&&['Kea subnet','Kea leases'].every(name=>(s.Sources??[]).some(x=>x.System===name&&fresh(x)))
  el('pair-status').textContent=!live?'Refresh both peers. Observations are incomplete or expired.':
   issue?.Problem??'Both servers have the same settings for this subnet and know the same leases.'
  el('pair-changes').textContent=pair?.Updates?'A change goes to both servers, one after the other. While one of them takes it, the other one answers all devices.':'zonectl only reads these two servers. An operator can grant changes at both.'
  const row=(n?:KeaNetwork)=>{
   const ha=n?.HA
   return [ha?.Member??'Unknown',ha?.Role??'Unknown',ha?.State??'Unavailable',ha?.InTouch?ha.LastState:'No current contact',ha?.Serves?ha.Serves.join(', ')||'Nobody':'Unknown',String(n?.Leases?.length??'Unavailable')]
  }
  table('pair-members',['Member','Role','Local state','Last heard of the other','Answers the devices of','Lease records'],[row(s.Network),row(pair?.Network)])
 }
 const {Relays=[],Options={},Classes=[]}=s.Network
 const hasPolicy=Relays.length>0||Classes.length>0
 el('dhcp-path').hidden=!hasPolicy
 if(hasPolicy){
  const src=(s.Sources??[]).find(x=>x.System===dhcp+' subnet')
  const relays=Relays.length?'Relay addresses '+Relays.join(', '):'No explicit relay addresses in this subnet'
  el('relay-coverage').textContent=relays+' · '+(src&&fresh(src)?'Observed '+src.Observed:'Expired. Save fresh observations.')
  const describe=(set:OptionSet)=>Object.entries(set).map(([name,value])=>name+' = '+value).join('\n')||'No supported values'
  table('policy-options',['Applied at','Configured options'],[['Subnet',describe(Options)],...Classes.map(c=>['Client class '+c.Name,describe(c.Options)])])
 }
 const secondary=s.Replication
 el('replication').hidden=!secondary
 if(secondary){
  const failure=issues.find(x=>x.Source==='PowerDNS secondary')
  const timely=[secondary.Source,...(secondary.Answers??[]).map(a=>a.Source),...(s.Answers??[]).filter(a=>a.Source.System==='authority').map(a=>a.Source)].every(fresh)
  el('replicaStatus').textContent=!timely?'Refresh both authorities before making changes.':failure?.Problem??'Both serials and the selected answers match.'
  table('serials',['Zone','Primary '+secondary.Primary,'Secondary '+secondary.Secondary],(secondary.Serials??[]).map(v=>[v.Zone,String(v.Primary??'Unavailable'),String(v.Secondary??'Unavailable')]))
 }
 updateSearchStatus()
 updateCapacityStatus()
 updateV6Status()
 put('sampled',s.Sampled?'The names of '+s.Sampled+' of the '+(s.Plan??[]).length+' planned devices were looked up. The others show no answer.':'')
 drawPlan()
 drawPublished()
 const repairs=(current.Repairs??[]).flatMap(r=>{
  const who=r.Name+'\n'+r.Device,side=(r.Keep==='plan'?'the plan, ':'what the device uses, ')+r.Address
  return r.Blocked?[[who,side,'Not possible','',r.Blocked+'.']]:(r.Steps??[]).map(x=>[who,side,x.Provider+'\n'+x.Target,x.Before,x.After])
 })
 pages('repairs',['Device','To keep','Service and target','Now','Proposed'],repairs,x=>x)
 el('repair-panel').hidden=!current.Repairs?.length
 pages('findings',['Name or IP','Source','Observation','Next action'],issues,x=>{
  // The comparison can expire while the tab remains open.
  const unconfirmed=x.Source===dhcp&&!leasesKnown||x.Source===dns&&!zonesKnown
  const missing=unconfirmed&&x.Source===dhcp&&x.Problem==='No current lease observed'
  const note=unconfirmed&&!x.Problem.startsWith('Unconfirmed')&&x.Problem!=='Lease status unknown'?'Unconfirmed · ':''
  return [x.Name||x.Address,x.Source,missing?'Lease status unknown':note+x.Problem,missing?'Refresh the subnet and leases before acting.':x.Action]
 })
}
// A plan can hold tens of thousands of devices. What belongs to each is looked up
// once for each report, so that the filter keeps up with the typing.
let planIndex:{of:InventoryReport,text:string[],leased:Map<string,Lease[]>,answered:Map<string,Answer[]>}|undefined
function indexPlan(report:InventoryReport){
 if(planIndex?.of===report)return planIndex
 const s=report.Snapshot
 const collect=<T>(list:T[],keys:(x:T)=>string[])=>{
  const m=new Map<string,T[]>()
  for(const x of list)for(const k of keys(x)){const old=m.get(k);if(old)old.push(x);else m.set(k,[x])}
  return m
 }
 return planIndex={of:report,text:(s.Plan??[]).map(a=>Object.values(a).join(' ').toLowerCase()),leased:collect(s.Network.Leases??[],l=>[l.Device,l.Address]),
  answered:collect([...(s.Answers??[]),...(s.Replication?.Answers??[])],r=>[r.Type+' '+r.Name])}
}
function drawPlan(){
 if(!current)return
 const s=current.Snapshot,dhcp=s.DHCPServer??'Kea',{text,leased,answered}=indexPlan(current),query=input('search').value.toLowerCase()
 const leasesRead=currentLeases(current)
 pages('assignments',['CSV assignment','Owner and device',dhcp+' lease','Forward lookup','Reverse lookup of the planned address'],(s.Plan??[]).filter((_,i)=>text[i].includes(query)),a=>{
  const leases=[...new Set([...(leased.get(a.Device)??[]),...(leased.get(a.Address)??[])])]
  const answers=(typ:string)=>(answered.get(typ+' '+(typ==='PTR'?reverseName(a.Address):a.Name))??[]).map(r=>{
   const value=r.Values?.join(', ')||r.Status||'Unavailable'
   if(!fresh(r.Source))return r.Server+'\nUnconfirmed · '+value
   const ttl=r.NegativeTTL===undefined?'TTL '+r.TTL:'Negative TTL '+r.NegativeTTL
   return r.Server+'\n'+value+' · '+ttl+'s at lookup'
  }).join('\n')
  const leaseState=(l:Lease)=>{
   const state=l.State===1?'Declined':l.State===2?(s.DHCPServer?'Expired':'Reclaimed'):l.State?'State '+l.State:l.End*1000>now()?'Active':'Expired'
   if(leasesRead)return state
   const end=l.End>0&&l.End<4294967295?'Last recorded end '+new Date(l.End*1000).toISOString():'No expiry recorded'
   return 'Lease status unknown\n'+(state==='Expired'?end:'Unconfirmed · '+state)
  }
  return [a.Name+'\n'+a.Address,a.Owner+'\n'+a.Device+(a.Tags?'\n'+a.Tags:''),leases.map(l=>l.Address+' · '+l.Device+'\n'+leaseState(l)).join('\n')||(leasesRead?'No lease observed':'Lease status unknown'),answers(a.Address.includes(':')?'AAAA':'A'),answers('PTR')]
 })
}
// drawPublished names the devices that zonectl has published and the plan does not
// have. The table above compares only what the plan names.
function drawPublished(){
 const dest=el('published')
 dest.replaceChildren()
 if(!current)return
 const planned=new Set((current.Snapshot.Plan??[]).map(a=>a.Address))
 const more=work.filter(w=>['awaiting-observation','verified','retire-proposed','retire-approved'].includes(w.State)&&!planned.has(w.Plan.Claim.Address))
 if(!more.length)return
 const about=document.createElement('p')
 about.textContent='zonectl looks after '+(more.length===1?'one more device':more.length+' more devices')+' that this plan does not name. Device changes has the state of each one, and compares it with the live systems.'
 dest.append(about,lines([...more.slice(0,10).map(w=>w.Plan.Claim.Name+' · '+w.Plan.Claim.Address+' · '+w.State),...(more.length>10?['and '+(more.length-10)+' more']:[])]))
}
// Redrawing takes away what a person has selected, so it happens only when
// something has changed.
setInterval(()=>{
 if(!current)return
 if(phase()!==drawnPhase)render()
 updateSearchStatus()
 updateCapacityStatus()
 updateV6Status()
},5000)
function reverseName(address:string){
 if(!address.includes(':'))return address.split('.').reverse().join('.')+'.in-addr.arpa.'
 const [head,tail]=address.split('::')
 const left=head?head.split(':'):[],right=tail?tail.split(':'):[]
 const groups=[...left,...Array(address.includes('::')?8-left.length-right.length:0).fill('0'),...right]
 return [...groups.map(g=>g.padStart(4,'0')).join('')].reverse().join('.')+'.ip6.arpa.'
}
// refreshEstate shows its own error, because a site must work without it.
const refreshEstate=()=>drawEstate().catch(e=>{
 if(e instanceof Stale)return
 el('estate').hidden=false
 fail(e,'estate-status')
})
let loadSequence=0
// loadInventoryReport is done when the site can be used. Parts that ask live
// servers may still be on their way, and the last one ends the message.
async function loadInventoryReport(path='inventory',body?:BodyInit){
 const sequence=++loadSequence
 clearResults()
 message('Loading observations…')
 const before=said
 const answer=api(path,body) as Promise<InventoryReport>
 // Saving changes the numbers of the overview, so that is read afterwards.
 const overview=path==='refresh'||path==='plan'?answer.catch(()=>{}).then(refreshEstate):refreshEstate()
 try{
  const report=await answer
  if(sequence!==loadSequence)return false
  current=report
  pageSizes.clear()
  el('workspace').hidden=false
  render()
  const {rest}=await changes(true)
  void Promise.all([rest,overview]).then(()=>{
   if(sequence!==loadSequence||current!==report)return
   el('mode').textContent=path==='preview'?'Preview only. No changes saved.':'Read-only comparison. Missing observations do not establish availability.'
   // What this person did meanwhile is more important.
   if(said!==before)return
   message((path==='refresh'||path==='plan'?'Observations saved. ':'')+(report.Snapshot.Plan?.length?findingCount(report):'No plan yet. Preview a CSV file to compare it with the connected services.'))
  })
  return true
 }catch(e){
  if(sequence===loadSequence)fail(e)
  return false
 }
}
// Show who is signed in instead of an empty token field.
function signedIn(text:string){
 el('signed-in').textContent=text
 el('signed-in').hidden=!text
 el('sign-in').hidden=!!text
 el('logins').hidden=!!text
 el('disconnect').hidden=!text
}
// Everything in the page that starts empty was filled by this script. Emptying it
// all leaves nothing of a site or person behind, whatever is added later.
const places=[...document.querySelectorAll<HTMLElement>('#workspace [id],#message')].filter(x=>!x.firstElementChild&&(!x.textContent||x.id==='message')&&!x.matches('input,select,textarea'))
// What starts hidden is shown only to a role or at a site that needs it.
const guarded=[...document.querySelectorAll<HTMLElement>('#workspace [hidden]')]
function resetSite(){
 session++
 refreshing=0
 refreshNote()
 for(const x of guarded)x.hidden=true
 for(const b of busy)b.removeAttribute('aria-disabled')
 busy=new Set()
 for(const x of places)x.replaceChildren()
 for(const form of document.querySelectorAll<HTMLFormElement>('#workspace form'))form.reset()
 for(const id of ['search','records-until'])input(id).value=''
 pageSizes.clear()
 drafts.clear()
 tickets=[]
 ticketNote=''
 freezes=[]
 windows=undefined
 views=[]
 work=[]
 finishedShown=finishedStep
 revealed.clear()
 requestID=crypto.randomUUID()
 freezeID='freeze-'+crypto.randomUUID()
 forgetBulk()
 resetRestore()
 resetMove()
 resetCapacity()
 resetSearch()
 resetPlan()
 resetV6()
 resetNetworks()
 resetRecords()
 resetSigning()
 el('template').replaceChildren()
 delete el('template').dataset.list
 el('scope').textContent='Local workspace'
 current=undefined
 planIndex=undefined
 drawnPhase=''
 actionRole=undefined
 person={ID:'',Role:''}
 el('workspace').hidden=true
}
type Waiting={ID:string,Name:string,Address:string,Owner:string,State:string,Role:string,Action:string,Due?:string}
type Summary=SiteEntry&{Problem:string,Saved:string|null,Current:boolean,Devices:number,Held:number,Findings:number,Attention:Waiting[],Frozen:string,Next:string}
type SiteMatches=SiteEntry&{Problem:string,Current:boolean,Matches:number,Truncated:boolean,Entries:InventoryEntry[]}
let findSequence=0
function clearFind(){
 findSequence++
 el('find-status').textContent=''
 el('find-results').replaceChildren()
}
let estateSequence=0
function clearEstate(){
 estateSequence++
 clearFind()
 input('find').value=''
 el('estate').hidden=true
 el('site-choice').hidden=true
 for(const id of ['estate-status','estate-sites','estate-work','site'])el(id).replaceChildren()
}
function openSite(id:string){
 const choice=el('site') as HTMLSelectElement
 choice.value=id
 choice.dispatchEvent(new Event('change'))
 choice.focus()
}
// Put an open button in the last cell of each row.
function openButtons(table:string,rows:SiteEntry[]){
 const cells=el(table).querySelectorAll<HTMLTableRowElement>('tbody tr')
 rows.forEach((s,i)=>{
  const row=cells[i].cells
  row[row.length-1].append(button('Open '+s.Site,undefined,()=>openSite(s.ID)))
 })
}
async function drawEstate(){
 const sequence=++estateSequence
 const list=await api('overview') as Summary[]
 if(sequence!==estateSequence)return
 const refocus=keepFocus()
 // One site needs no list to choose from, but its open work matters as much.
 const one=list.length<2
 el('estate-title').textContent=one?'Overview':'All sites'
 el('estate-about').textContent=one?'Open work at this site, from saved data.':'Saved data from every site you can use. Nothing here contacts a DNS or DHCP server.'
 el('find-form').hidden=one
 el('estate-work').replaceChildren()
 const age=(s:Summary)=>s.Problem||(s.Saved?s.Saved+(s.Current?'\nCurrent':'\nExpired'):'Never saved')
 table('estate-sites',['Site','Your role','Last saved','Devices','Findings when saved','Next step','Open'],
  list.map(s=>[s.Site+'\n'+s.Prefix+' '+s.View,s.Role,age(s),s.Problem?'Unknown':s.Devices+(s.Held?' and '+s.Held+' held':''),s.Problem?'Unknown':String(s.Findings),(s.Frozen?s.Frozen+'\n':'')+s.Next,'']))
 openButtons('estate-sites',list)
 const work=list.flatMap(s=>s.Attention.map(a=>({s,a})))
 const missing=list.filter(s=>s.Problem).length
 const names=work.filter(x=>x.a.State==='domain').length,found=work.filter(x=>x.a.State==='alert').length,waiting=work.length-names-found
 el('estate-status').textContent=(found?found+(found===1?' problem was found by the site watch. ':' problems were found by the site watch. '):'')+(names?names+(names===1?' domain problem is open. ':' domain problems are open. '):'')+(waiting?waiting+(waiting===1?' change is waiting.':' changes are waiting.'):missing?'No waiting changes were found at the sites that could be read.':'No changes are waiting.')+(missing?' '+missing+' of '+list.length+' sites could not be read.':'')
 if(work.length){
  table('estate-work',['Site','Device','Waiting for','Action','Open'],work.map(({s,a})=>[s.Site,a.Name+'\n'+a.Address,a.Role+(a.Role===s.Role?' (you)':''),a.Action+(a.Due?'\nRetire on '+a.Due:''),'']))
  openButtons('estate-work',work.map(x=>x.s))
 }
 el('estate').hidden=false
 refocus()
}
el('find-form').onsubmit=async e=>{
 e.preventDefault()
 clearFind()
 const sequence=findSequence
 const term=input('find').value.trim()
 if(!term){el('find-status').textContent='Enter a search term.';return}
 el('find-status').textContent='Searching saved data at every site.'
 try{
  const list=await api('find?q='+encodeURIComponent(term)) as SiteMatches[]
  if(sequence!==findSequence)return
  const rows=list.flatMap(s=>s.Entries.filter(x=>x.Matched).map(x=>({s,x})))
  const missing=list.filter(s=>s.Problem).map(s=>s.Site)
  const cut=list.filter(s=>s.Truncated).map(s=>s.Site)
  const hits=list.filter(s=>s.Matches).length
  el('find-status').textContent=(rows.length?list.reduce((n,s)=>n+s.Matches,0)+' records at '+hits+(hits===1?' site.':' sites.'):'No saved record matches. That does not show an address is free.')+
   (missing.length?' Not searched: '+missing.join(', ')+'.':'')+(cut.length?' More results at '+cut.join(', ')+'. Open the site to see them all.':'')
  if(!rows.length)return
  table('find-results',['Site','Address and name','Owner and device','Source','Detail','Open'],rows.map(({s,x})=>[s.Site,[x.Address,x.Name].filter(Boolean).join('\n'),[x.Owner,x.Device].filter(Boolean).join('\n'),x.Kind+(s.Current?'':'\nExpired'),x.Detail,'']))
  openButtons('find-results',rows.map(r=>r.s))
 }catch(error){if(sequence===findSequence)fail(error,'find-status')}
}
// One token can serve several sites. Each choice clears the previous site's data.
async function loadSites(){
 site=''
 clearEstate()
 const choice=el('site') as HTMLSelectElement
 try{
  const list=await api('sites').catch(e=>{if(!(e instanceof Stale))signedIn('');throw e}) as SiteEntry[]
  const many=new Set(list.map(s=>s.Tenant)).size>1
  for(const s of list)choice.append(new Option([...(many?[s.Tenant]:[]),s.Site,s.Prefix,s.View,s.Role].join(' · '),s.ID))
  el('site-choice').hidden=list.length<2
  if(list.length>1)site=list[0].ID
 }catch(e){fail(e);return}
 await loadInventoryReport()
}
el('site').onchange=()=>{
 resetSite()
 site=(el('site') as HTMLSelectElement).value
 void loadInventoryReport()
}
// enter starts with nothing of the person before.
function enter(value:string){
 resetSite()
 known=false
 token=value
 signedIn('Signing in')
 void loadSites()
}
// Organization sign-in. The secret stays in this tab, and the code in the
// address only works together with it.
const base64url=(b:Uint8Array)=>btoa(String.fromCharCode(...b)).replaceAll('+','-').replaceAll('/','_').replace(/=+$/,'')
async function startLogin(name:string){
 const secret=base64url(crypto.getRandomValues(new Uint8Array(32)))
 const sum=await crypto.subtle.digest('SHA-256',new TextEncoder().encode(secret))
 sessionStorage.setItem('login',secret)
 location.assign('/login?name='+encodeURIComponent(name)+'&challenge='+base64url(new Uint8Array(sum)))
}
async function finishLogin(){
 const mark=location.hash
 const secret=sessionStorage.getItem('login')
 if(mark.startsWith('#login')){history.replaceState(null,'','/');sessionStorage.removeItem('login')}
 if(mark==='#login-failed'){show('The sign-in did not work. Try again, or ask your administrator.',true);return}
 if(mark==='#login-unavailable'){show('The sign-in service cannot be reached.',true);return}
 if(mark==='#login-unknown'){show('There is no sign-in with this name. Ask your administrator how it is spelled.',true);return}
 if(!mark.startsWith('#login='))return
 const ID=mark.slice(7)
 if(!secret){
  // Someone started this sign-in in a terminal, or sent this address.
  el('terminal-code').textContent='Code for the terminal: '+ID+'. Enter it only if you started zonectl login yourself, and never give it to anyone.'
  el('terminal-code').hidden=false
  return
 }
 signedIn('Signing in')
 try{
  const s=await api('session',JSON.stringify({ID,Verifier:secret}))
  enter(s.Token)
 }catch(e){signedIn('');fail(e)}
}
async function offerLogins(){
 const names=await api('logins').catch(()=>[]) as string[]
 el('logins').replaceChildren(...names.map(name=>{
  if(name)return button('Sign in with '+name,undefined,()=>startLogin(name))
  // Several organizations use this server, and it names none of them.
  const both=document.createElement('span'),label=document.createElement('label'),field=document.createElement('input')
  label.append('Name of your sign-in ',field)
  const b=button('Sign in',undefined,()=>{const own=field.value.trim();if(own)return startLogin(own)})
  field.onkeydown=e=>{if(e.key==='Enter'){e.preventDefault();b.click()}}
  both.append(label,' ',b)
  return both
 }))
}
void offerLogins()
void finishLogin()
el('login').onsubmit=e=>{
 e.preventDefault()
 const value=input('token').value
 input('token').value=''
 enter(value)
}
el('import').onsubmit=e=>{
 e.preventDefault()
 const file=input('csv').files?.[0]
 if(file)void once(submitter(e),()=>loadInventoryReport((submitter(e) as HTMLButtonElement).value,file))
}
type PlanReport={Saved:string,Changes:{Address:string,Kind:string,Saved:string,Current:string}[],
 Plan:{Source:Source,Version:string,Routing:string,Revision:string,Notes:string[],
  Rows:(Assignment&{ID:number,Ref?:string,Node:string,Interface:string,Unmapped:string[]})[],
  Occupied:{First:string,Last:string,Object:string,Name:string,Device:string,Reason:string}[]}}
let planRevision=''
function resetPlan(){
 planRevision=''
 el('netbox-save').hidden=true
 el('netbox-detail').hidden=true
 el('netbox-status').textContent=''
 for(const id of ['netbox-changes','netbox-held','netbox-rows','netbox-notes'])el(id).replaceChildren()
}
el('netbox-read').onclick=()=>once(el('netbox-read'),async()=>{
 resetPlan()
 el('netbox-status').textContent='Reading the plan.'
 try{
  const {Plan:p,Saved,Changes}=await api('plan') as PlanReport
  planRevision=p.Revision
  el('netbox-status').textContent=p.Source.System+' '+p.Version+', '+p.Routing+'. '+p.Rows.length+' devices, '+p.Occupied.length+' held, '+Changes.length+' differences. '+(Saved===p.Revision?'This is the saved plan.':'Review it, then save.')
  pages('netbox-changes',['Address','Difference','Saved here','In the plan'],Changes,c=>[c.Address,c.Kind,c.Saved||'None',c.Current||'None'])
  pages('netbox-held',['Addresses','Record','Name and device','Reason'],p.Occupied,o=>[o.First===o.Last?o.First:o.First+' - '+o.Last,o.Object,[o.Name,o.Device].filter(Boolean).join('\n')||'None',o.Reason])
  pages('netbox-rows',['Address','Name and device','Owner','Record','Not imported'],p.Rows,r=>[r.Address,r.Name+'\n'+r.Device,r.Owner,(r.Ref||'ip-address/'+r.ID)+' '+r.Node+' '+r.Interface,r.Unmapped.join(', ')||'Nothing'])
  el('netbox-notes').replaceChildren(...p.Notes.map(note=>{const li=document.createElement('li');li.textContent=note;return li}))
  el('netbox-detail').hidden=false
  el('netbox-save').hidden=p.Rows.length===0
 }catch(e){
  if(e instanceof Stale)return
  resetPlan()
  fail(e,'netbox-status')
 }
})
el('netbox-save').onclick=()=>once(el('netbox-save'),async()=>{
 if(await loadInventoryReport('plan',JSON.stringify({Revision:planRevision})))resetPlan()
})
el('reload').onclick=()=>once(el('reload'),()=>loadInventoryReport())
input('search').oninput=drawPlan
// The file holds exactly what the server sent, so every number and checksum stays right.
const download=(path:string)=>once(el(path),async()=>{
 const file='zonectl-'+path+'.json',before=said
 const result=await ask(path,undefined,longPatience)
 save(file,'application/json',result.raw)
 if(said===before)message('Download started for '+file+'. Check your browser for the saved file.')
})
el('history').onclick=()=>download('history')
el('export').onclick=()=>download('export')
el('observer').onsubmit=e=>{
 e.preventDefault()
 void act(submitter(e),async()=>{
  await api('observe',await content('report'))
  return 'Verified the client, lease and DNS observations.'
 })
}
type HistoryEvent={Kind:string,Actor:string,Occurred:string,Body:Record<string,any>}
const kinds:Record<string,string>={proposed:'Requested',approved:'Approved',reserving:'Started the reservation',persisting:'Reservation confirmed, saving it permanently',readback:'Read both services again',dispatch:'Sent to the service',accepted:'The service accepted it',
 uncertain:'The service gave no clear answer',conflict:'Stopped by a difference','publishing-A':'Started the forward record','publishing-PTR':'Started the reverse record','awaiting-observation':'Published, waiting for a client check',verified:'Verified with a real client',observation:'Client report checked',
 'retire-proposed':'Retirement requested','retire-approved':'Retirement approved','withdrawing-A':'Started removing the forward record','withdrawing-PTR':'Started removing the reverse record',unreserving:'Started removing the reservation','persisting-retirement':'Reservation removed, saving that permanently',
 removed:'Removed from both services','on-hold':'Address on hold',hold:'Checked for safe release','retirement-readback':'Read both services again','reuse-check':'Looked for other uses of the address',retired:'Released',superseded:'Ended, because it no longer exists at the services',superseding:'Reason it ended','restore-accepted':'Restored database accepted',cancelled:'Cancelled',cancellation:'Reason for the cancellation',scheduled:'Scheduled',unscheduled:'Schedule cancelled','schedule-run':'Schedule started an attempt','schedule-result':'Schedule result'}
const actions:Record<string,string>={'config-set':'reservation','config-write':'permanent reservation',A:'forward record',PTR:'reverse record','remove-A':'removal of the forward record','remove-PTR':'removal of the reverse record','remove-reservation':'removal of the reservation','persist-removal':'permanent removal'}
// Keep the observer's report distinct from what the services returned. These
// values describe that one check, even if the address has since been reused.
type ClientCheck={
 Issue?:string
 Client?:{Device:string,Location:string,Address:string,Bound:number,Renewed:number,Lifetime:number,
  DNS:string,Domain:string,Queried:number,Forward:string,Reverse:string}
 Readback?:{Network?:{Reservations?:Assignment[],Leases?:Lease[]},Answers?:Answer[]}
}
function observationDetails(b:ClientCheck){
 const info:string[]=[]
 const reported=b.Client,seen=b.Readback
 const stamp=(n:number)=>Number.isSafeInteger(n)&&n>0&&n<=8640000000000?new Date(n*1000).toISOString():'unknown time'
 if(b.Issue)info.push('Verification failed. '+b.Issue)
 if(!reported)return lines([...info,'No client report in this event.'])
 const field=(value:unknown)=>typeof value==='string'&&value?value:'unknown'
 info.push('Client '+field(reported.Device)+' at '+field(reported.Location)+' received '+field(reported.Address),
  'Acquired '+stamp(reported.Bound)+' · Renewed '+stamp(reported.Renewed)+' · Lifetime '+(reported.Lifetime>0?reported.Lifetime+' s':'unknown'),
  'DNS servers '+field(reported.DNS)+' · Domain '+field(reported.Domain),
  'Client lookup '+stamp(reported.Queried)+' · Forward '+field(reported.Forward)+' · Reverse '+field(reported.Reverse))
 const related=(a:Assignment|Lease)=>(reported.Device&&a.Device===reported.Device)||(reported.Address&&a.Address===reported.Address)
 const reservations:Assignment[]=(seen?.Network?.Reservations??[]).filter(related)
 const leases:Lease[]=(seen?.Network?.Leases??[]).filter(related)
 for(const a of reservations)info.push('Reservation '+field(a.Address)+' for '+field(a.Device))
 if(!reservations.length)info.push('No matching reservation in the readback.')
 for(const l of leases)info.push('Lease '+field(l.Address)+' for '+field(l.Device)+' · Ends '+stamp(l.End)+' · State '+(l.State??'unknown'))
 if(!leases.length)info.push('No matching lease in the readback.')
 const answers:Answer[]=seen?.Answers??[]
 for(const a of answers){
  const ttl=a.NegativeTTL??a.TTL
  info.push(field(a.Server)+' · '+field(a.Name)+' '+field(a.Type)+' · '+
   (a.Source?.Problem||[field(a.Status),a.Values?.join(', '),ttl==null?'TTL unknown':'TTL '+ttl+' s'].filter(Boolean).join(' · ')))
 }
 if(!answers.length)info.push('No DNS answers in the readback.')
 return lines(info)
}
function drawHistory(place:HTMLElement,events:HistoryEvent[]){
 const t=document.createElement('table'),wide=document.createElement('div')
 wide.append(t)
 scrolls(wide)
 const head=t.createTHead().insertRow()
 for(const v of ['Time','Who','What','Details']){const th=document.createElement('th');th.scope='col';th.textContent=v;head.append(th)}
 const body=t.createTBody()
 for(const e of events){
  const b=e.Body??{},r=body.insertRow()
  const step=b.Action?(actions[b.Action]??b.Action)+(b.Server?' at '+b.Server:'')+(b.Together?', together with '+(b.Together-1)+' other devices':''):''
  const detail=[step,b.Reason??'',b.Result??'',...(Array.isArray(b.Reasons)?b.Reasons:[]),...(Array.isArray(b.Notes)?b.Notes:[])].filter(Boolean).map(x=>String(x).replace(/\.$/,'')).join('. ')
  for(const v of [e.Occurred,e.Actor,kinds[e.Kind]??e.Kind,detail])r.insertCell().textContent=v
  if(e.Kind==='observation')r.cells[3].append(observationDetails(b))
 }
 const raw=document.createElement('details'),title=document.createElement('summary'),pre=document.createElement('pre')
 title.textContent='Raw history'
 pre.textContent=JSON.stringify(events,null,2)
 raw.append(title,pre)
 place.replaceChildren(wide,raw)
}
type Work = {
 State:string, Revision:string,
 Plan:{ID:string,Requester:string,Reason:string,RetireOn:string,Retirement:object|null,Claim:Assignment,
 Steps:{Provider:string,Target:string,Before:string,After:string,Recovery:string}[]}
}
// The ID stays the same until the request is stored or changed. So a second click
// after a lost answer asks for nothing new.
let requestID=crypto.randomUUID()
el('request').oninput=()=>{requestID=crypto.randomUUID()}
el('request').onsubmit=e=>{
 e.preventDefault()
 const form=el('request') as HTMLFormElement
 void act(submitter(e),async()=>{
  await api('request',JSON.stringify({ID:requestID,Request:Object.fromEntries(new FormData(form))}))
  requestID=crypto.randomUUID()
  form.reset()
  return 'Claim held. A different person with the approver role must approve this revision.'
 })
}
type BulkReport={Batch:string,Revision:string,Rows:{ID:string,Name:string,Device:string,Address:string,State:string,Revision:string,Problem:string}[],Counts:Record<string,number>,Next:string}
let bulk={batch:'',rows:'',shown:[] as string[]}
const bulkCall=(Action:string,Batch:string,Rows='',Revision='')=>api('bulk',JSON.stringify({Action,Batch,Rows,Revision})) as Promise<BulkReport>
function drawBulk(b:BulkReport){
 table('bulk-rows',['Device',el('identifier').textContent!,'Address','State'],b.Rows.map(r=>[r.Name,r.Device,r.Address||'None',r.Problem||r.State||'Free now']))
}
// A preview belongs to one file at one site. Nothing of it may be sent later.
function forgetBulk(){
 bulk={batch:'',rows:'',shown:[]}
 el('bulk-rows').replaceChildren()
 el('bulk-submit').hidden=true
}
input('bulk-csv').onchange=forgetBulk
el('bulk-form').onsubmit=e=>{
 e.preventDefault()
 void once(submitter(e),async()=>{
  forgetBulk()
  const rows=await content('bulk-csv'),batch='batch-'+crypto.randomUUID().slice(0,8)
  const b=await bulkCall('preview',batch,rows)
  bulk={batch,rows,shown:b.Rows.map(r=>r.Address)}
  drawBulk(b)
  el('bulk-submit').hidden=b.Rows.some(r=>r.Problem)
  message(b.Next)
 })
}
el('bulk-submit').onclick=()=>act(el('bulk-submit'),async()=>{
 const {batch,rows,shown}=bulk,b=await bulkCall('submit',batch,rows)
 el('bulk-submit').hidden=true
 drawBulk(b)
 const moved=b.Rows.filter((r,i)=>r.Address!==shown[i]).length
 return b.Rows.length+' devices requested as '+b.Batch+'. '+(moved?moved+(moved===1?' device':' devices')+' got another address than in the preview, because that was taken meanwhile. The table shows the new ones. ':'')+b.Next
})
// Changes that share a name and end in a number were requested together. Whoever
// decides about all of them at once must see each one, and nothing newer than
// what this page shows may be decided with them.
function drawBatches(list:Work[],role:string|undefined){
 const groups=new Map<string,Work[]>()
 for(const w of list){
  const name=/^(batch-.+)-\d{3}$/.exec(w.Plan.ID)?.[1]
  if(name)groups.set(name,[...(groups.get(name)??[]),w])
 }
 const dest=el('batches'),place=remember(dest),refocus=keepFocus()
 dest.replaceChildren()
 for(const [name,g] of groups){
  if(g.every(finished))continue
  const panel=document.createElement('details'),title=document.createElement('summary'),rows=document.createElement('div')
  panel.id='batch:'+name // no ID of a change contains a colon
  title.id='batch-title:'+name
  rows.id='batch-rows:'+name
  title.textContent=[name,g.length+(g.length===1?' device':' devices'),[...new Set(g.map(w=>w.State))].join(', ')].join(' · ')
  panel.append(title,rows)
  dest.append(panel)
  table(rows.id,['Device','Address','Owner and reason','Retire on','State'],g.map(({State,Plan:{Claim:c,Reason,RetireOn}})=>[c.Name+'\n'+c.Device,c.Address,c.Owner+'\n'+Reason,RetireOn,State]))
  const what=role==='approver'&&g.some(w=>w.State==='proposed')?'approve':role==='operator'&&g.some(w=>['approved','reserving','persisting','publishing-A','publishing-PTR'].includes(w.State))?'apply':''
  place(panel,what)
  if(what)panel.append(button((what==='approve'?'Approve all of ':'Apply all of ')+name,title,b=>act(b,async()=>{
   const now=await bulkCall('read',name)
   if(now.Rows.length!==g.length||now.Rows.some(r=>!g.some(w=>w.Plan.ID===r.ID&&w.State===r.State&&w.Revision===r.Revision)))throw Error('This batch has changed since the page showed it. Look at it again, then decide.')
   const done=await bulkCall(what,name,'',now.Revision)
   return done.Next+done.Rows.filter(r=>r.Problem).map(r=>' '+r.Name+' '+r.Problem).join('')
  })))
 }
 refocus()
}
type Prepared={Name:string,Owner:string,Reason:string,Days:number}
function offerTemplates(list:Prepared[]){
 const choice=el('template') as HTMLSelectElement,known=JSON.stringify(list)
 el('template-choice').hidden=!list.length
 if(choice.dataset.list===known)return // Keep what this person has chosen.
 choice.dataset.list=known
 choice.replaceChildren(...['',...list.map(t=>t.Name)].map(name=>new Option(name||'None',name)))
 choice.onchange=()=>{
  const t=list.find(x=>x.Name===choice.value)
  if(!t)return
  const form=(el('request') as HTMLFormElement).elements
  const set=(name:string,value:string)=>(form.namedItem(name) as HTMLInputElement).value=value
  set('Owner',t.Owner)
  set('Reason',t.Reason)
  set('RetireOn',new Date(now()+t.Days*864e5).toISOString().slice(0,10))
 }
}
type Registered={Name:string,Registrar:string,Owner:string,Expires:string,Renewal:string,Nameservers:string[]}
type ParentSide={Server:string,Problem:string,Delegated:boolean,Nameservers:string[],DS:string[]}
type ServerSide={Server:string,Problem:string,Serial:number,Nameservers:string[],Keys:number,Linked:string[]}
type DomainCheck={Parents:ParentSide[],Servers:ServerSide[],Registry?:{Expires:string,Registrar:string,Source:Source}}
type DomainAlert={ID:string,Domain:string,Owner:string,Level:string,Problem:string,Action:string,State:string,Since:string,Fixed?:string,Confirmed:boolean}
type DomainReport={Checked:string|null,Stale:boolean,Domains:{Name:string,Registration:Registered|null,Check:DomainCheck|null}[],Alerts:DomainAlert[],Next:string}
type MoveRow={Name:string,Type:string,State:string,TTL:number,Values:string[],Target?:string[],TargetTTL?:number,Note?:string}
type MoveReport={From:string,To:string,Checked:string,Revision:string,Counts:Record<string,number>,Rows:MoveRow[],Move:{Revision:string,State:string,Requester:string}|null,Left:number,Answers:string[],Ready:boolean,Next:string}
type RestoreReport={Older:boolean,Items:{ID:string,Name:string,Address:string,Device:string,State:string,Next:string,Why:string,Problem?:string}[],Unknown:Assignment[],Revision:string}
let restoreRole='',restoreSeen=''
function resetRestore(role=''){
 restoreRole=role
 restoreSeen=''
 el('restore').hidden=role!=='operator'&&role!=='approver'
 el('restore-form').hidden=true
 el('restore-state').textContent=''
 el('restore-items').replaceChildren()
}
function drawRestore(r:RestoreReport,accepted=false){
 const wrong=r.Items.filter(x=>x.Problem).length,moved=r.Items.filter(x=>x.Next!==x.State).length
 restoreSeen=accepted?'':r.Revision
 el('restore-state').textContent=(accepted?'Accepted. Changes can be applied again. ':r.Older?'This database lacks the last change made from here. Nothing is written until this is accepted. ':'This database holds the last change made from here. ')+
  r.Items.length+' open changes, '+moved+' to correct, '+wrong+' that someone must repair at the services first, '+r.Unknown.length+' reservations unknown to this history.'
 el('restore-items').replaceChildren()
 const rows=[...r.Items.map(x=>[x.Name+'\n'+x.Address,x.State,x.Problem?'Repair first':x.Next===x.State?'No change':x.Next,x.Problem??x.Why]),
  ...r.Unknown.map(x=>[(x.Name||x.Device)+'\n'+x.Address,'Not in this history','Stays as it is','Kea reserves it for '+x.Device+'. It is never given to another device.'])]
 if(rows.length)table('restore-items',['Device','State in this history','After accepting','Live services'],rows)
 el('restore-form').hidden=accepted||restoreRole!=='approver'||wrong>0
}
el('restore-read').onclick=()=>once(el('restore-read'),async()=>{
 el('restore-form').hidden=true
 message('Comparing with the live services…')
 drawRestore(await api('restore') as RestoreReport)
 message('Compared.')
})
el('restore-form').onsubmit=e=>{
 e.preventDefault()
 const form=el('restore-form') as HTMLFormElement
 let done:RestoreReport|undefined
 void act(submitter(e),async()=>{
  done=await api('restore',JSON.stringify({Revision:restoreSeen,Reason:String(new FormData(form).get('Reason'))})) as RestoreReport
  form.reset()
  return 'Restored database accepted.'
 },async()=>{
  if(done)drawRestore(done,true)
  await changes()
 })
}
let moveUser={ID:'',Role:''}
function resetMove(){
 for(const id of ['move-sides','move-next','move-ticket','move-counts','move-rows'])el(id).replaceChildren()
 el('move-form').hidden=true
}
function drawMove(m:MoveReport){
 el('move-sides').textContent='From '+m.From+' to '+m.To+'. Compared '+m.Checked+'.'
 el('move-next').textContent=(m.Ready?'Ready. ':'')+m.Next+(m.Answers.length?' Different answers: '+m.Answers.join(', ')+'.':'')
 const states:Record<string,string>={same:'The same at both',missing:'To copy',different:'Different',review:'To review by hand',extra:'Only at the new provider',target:'Set by the new provider'}
 table('move-counts',['Record sets','Number'],Object.entries(states).filter(([k])=>m.Counts[k]).map(([k,v])=>[v,String(m.Counts[k])]))
 const rows=m.Rows.filter(r=>r.State!=='same')
 const {ID,Role}=moveUser,state=m.Move?.State,current=m.Move?.Revision===m.Revision
 // Tickets come newest first, so the first one belongs to the latest move.
 const last=tickets.find(t=>t.Change.startsWith('move/'))
 el('move-ticket').replaceChildren(...(state&&state!=='withdrawn'&&last?ticketLinks(last.Change):[]))
 let action='',label='',revision=m.Revision
 if(Role==='operator'&&state==='approved'&&m.Left){action='copy';label='Copy the approved record sets';revision=m.Move!.Revision}
 else if(Role==='operator'&&m.Left&&!(state==='proposed'&&current)){action='propose';label='Propose copying '+m.Left+' record sets'}
 else if(Role==='approver'&&state==='proposed'&&current&&!samePerson(ID,m.Move!.Requester)){action='approve';label='Approve copying '+m.Left+' record sets'}
 const undo=Role==='operator'&&(state==='staged'||state==='approved')
 // Whoever approves the list must have seen all of it.
 pages('move-rows',['Name and type','State','Current provider','New provider','Note'],rows,r=>[r.Name+'\n'+r.Type,states[r.State]??r.State,r.Values.length?r.Values.join('\n')+'\nTTL '+r.TTL:'None',r.Target?.length?r.Target.join('\n')+'\nTTL '+r.TargetTTL:'None',r.Note??''],all=>{
  const unread=action==='approve'&&!all
  ;(el('move-act') as HTMLButtonElement).disabled=unread
  el('move-unread').hidden=!unread
 })
 el('move-act').hidden=!action
 el('move-act').textContent=label
 el('move-withdraw').hidden=!undo
 el('move-form').hidden=!action&&!undo
 const send=(from:HTMLElement,Action:string,Revision:string)=>{
  if(!input('move-reason').reportValidity())return
  return once(from,async()=>{
   message('Working at both providers.')
   drawMove(await api('move',JSON.stringify({Action,Revision,Reason:input('move-reason').value})) as MoveReport)
   input('move-reason').value=''
   message('Done. Read the next step.')
  })
 }
 el('move-form').onsubmit=e=>{e.preventDefault();if(action)void send(el('move-act'),action,revision)}
 el('move-withdraw').onclick=()=>void send(el('move-withdraw'),'withdraw',m.Move!.Revision)
}
el('move-read').onclick=()=>once(el('move-read'),async()=>{
 resetMove()
 el('move-next').textContent='Reading both providers.'
 try{
  drawMove(await api('move') as MoveReport)
 }catch(e){fail(e,'move-next')}
})
type Ticket={Change:string,Key:string,Link:string}
let tickets:Ticket[]=[]
let ticketNote=''
async function readTickets(connected:boolean){
 const started=session,list=connected?await (api('tickets') as Promise<Ticket[]>).catch(()=>undefined):[]
 if(started!==session)return
 tickets=list??[]
 // The site and its network plan each send their newest 1000.
 const plan=list?.filter(t=>t.Change.startsWith('net/')).length??0
 ticketNote=!list?'The tickets cannot be read, so their links are missing here.':Math.max(plan,list.length-plan)>=1000?'Links to the newest 1000 tickets are shown.':''
}
// ticketLinks shows the tickets that follow a change, if a system is connected.
// A name starts with the kind of the change. Only a device request has none.
function ticketLinks(id:string){
 return tickets.filter(t=>(t.Change===id||t.Change===id+'/retirement')&&/^https?:\/\//.test(t.Link)).map(t=>{
  const p=document.createElement('p'),a=document.createElement('a')
  a.href=t.Link
  a.target='_blank'
  a.rel='noopener noreferrer'
  a.textContent=(t.Change===id?'Ticket ':'Ticket for the retirement ')+t.Key
  p.append(a)
  return p
 })
}
type SetState={TTL:number,Values:string[]}
type RecordSet={Zone:string,Name:string,Type:string,Before?:SetState,After?:SetState}
type RecordChange={ID:string,Revision:string,Reason:string,State:string,Requester:string,Approver:string,Proposed:string,Undoes?:string,Until?:string,Ends?:string,Prolongs?:string,Sets:RecordSet[],Notes:string[],Views:string[],Published?:string,CacheUntil?:string,Answer?:string,May:string[],Next:string,Answers:{Server:string,Name:string,Type:string,State:string,Values:string[],TTL:number,Problem?:string}[]}
type RecordList={Requests:RecordChange[],Writes:boolean,Next:string}
type ZoneList={Checked:string,Total:number,Matches:number,Sets:{Name:string,Shown:string,Type:string,TTL:number,Values:string[],Keeper:string,General?:boolean}[],Problems?:string[]} // a worker of an earlier version sends neither
const recordCall=(Action:string,x:{ID?:string,Of?:string,Rows?:string,Revision?:string,Reason?:string,Until?:string}={})=>api('records',JSON.stringify({Action,ID:'',Of:'',Rows:'',Revision:'',Reason:'',Until:'',...x})) as Promise<RecordChange>
let recordSheet='',recordID='',recordUntil='',recordSequence=0
const undoIDs=new Map<string,string>() // a repeated click asks for nothing new
const recentRecords=new Set<string>() // what this person just did stays in view
let policyZone=''
// These types are settings of a server. They have no lifetime.
const settingTypes=['ACCESS','FORWARD','DHCP']
// A rule is about a name of others, and a setting belongs to a server. The place
// where zonectl keeps them helps nobody.
function recordName(s:{Name:string,Type:string}){
 const tail=s.Type==='POLICY'&&policyZone?'.'+policyZone:s.Type==='DHCP'?'.dhcp.':s.Type==='ACCESS'?'.':''
 return tail&&s.Name.endsWith(tail)?s.Name.slice(0,-tail.length):s.Name
}
function resetRecords(){
 recordSequence++
 recordSheet=''
 undoIDs.clear()
 recentRecords.clear()
 el('records-submit').hidden=true
 el('records-panel').hidden=true
 chooseRecordAction()
}
type Explained={Name:string,Type:string,Result:string,Checked:string,Steps:{Part:string,Text:string}[]}
let explainSequence=0,canForget=false
el('explain-form').onsubmit=e=>{
 e.preventDefault()
 const form=el('explain-form') as HTMLFormElement,data=new FormData(form)
 // Only a device has such an identifier. The chosen type stays for the next name.
 if(/^([0-9a-f]{2}[:-]){2,}[0-9a-f]{2}$/i.test(String(data.get('name')??'').trim()))data.set('type','DHCP')
 const device=data.get('type')==='DHCP',sequence=++explainSequence,q=new URLSearchParams()
 for(const k of device?['name','type']:['name','type','from']){const v=String(data.get(k)??'').trim();if(v)q.set(k,v)}
 void once(submitter(e),async()=>{
  el('explain-steps').replaceChildren()
  el('explain-forget').replaceChildren()
  el('explain-result').textContent=device?'Asking the DHCP server and the zones.':'Asking the resolver and the zones.'
  try{
   const x=await api('explain?'+q) as Explained
   if(sequence!==explainSequence)return
   el('explain-result').textContent=x.Name+' '+x.Type+'. '+x.Result
   table('explain-steps',['Part','What it does here'],x.Steps.map(s=>[s.Part,s.Text]))
   if(!device&&person.Role==='operator'&&canForget)el('explain-forget').append(button('Clear '+x.Name+' from the cache of the resolver',undefined,b=>act(b,async()=>{
    const done=await api('forget',JSON.stringify({Name:x.Name})) as {Next:string}
    return done.Next
   },async()=>form.requestSubmit())))
  }catch(err){if(sequence===explainSequence)fail(err,'explain-result')}
 })
}
const setText=(s?:SetState)=>s?s.Values.join('\n')+(s.TTL?'\nTTL '+s.TTL:''):'None'
const setRows=(id:string,sets:RecordSet[])=>table(id,['Record','Now','After the change'],sets.map(s=>[recordName(s)+'\n'+s.Type,setText(s.Before),setText(s.After)]))
// line puts a field and the button that belongs to it on one line.
function line(panel:HTMLElement,field:HTMLElement){
 const row=document.createElement('div')
 row.className='action'
 row.append(field)
 panel.append(row)
 return row
}
function lines(items:string[]){
 const ul=document.createElement('ul')
 for(const text of items){const li=document.createElement('li');li.textContent=text;ul.append(li)}
 return ul
}
async function drawRecordChanges(role:string){
 const sequence=++recordSequence
 const r=await api('recordchanges') as RecordList
 if(sequence!==recordSequence)return
 el('records-next').textContent=r.Next
 el('records-panel').hidden=!r.Writes||!['requester','operator'].includes(role)
 const refocus=keepFocus(),dest=el('records-requests'),place=remember(dest)
 dest.replaceChildren()
 const closed=(c:RecordChange)=>['verified','replaced','cancelled'].includes(c.State)&&!recentRecords.has(c.ID),old=r.Requests.filter(closed)
 const group=document.createElement('details'),name=document.createElement('summary')
 group.id='records-closed'
 place(group)
 // The server sends only the newest closed changes.
 name.textContent=(old.length===1?'One closed change':old.length+' closed changes')+(old.length<20?'':'. Older ones are in the exported history')
 group.append(name)
 for(const c of r.Requests){
  const panel=document.createElement('details'),title=document.createElement('summary'),about=document.createElement('p'),rows=document.createElement('div'),result=document.createElement('div')
  panel.id='record:'+c.ID // no ID contains a colon
  title.id='record-title:'+c.ID
  place(panel,c.May.filter(x=>x==='approve'||x==='apply').join())
  title.textContent=[recordName(c.Sets[0])+' '+c.Sets[0].Type+(c.Sets.length>1?' and '+(c.Sets.length-1)+' more':''),c.State,c.ID].join(' · ')
  about.textContent=c.Requester+': '+c.Reason+'\n'+(c.Undoes?'Takes back '+c.Undoes+'.\n':'')+(c.Prolongs?'Keeps '+c.Prolongs+' for longer.\n':'')+(c.Until?'Ends by itself at '+c.Until+'.\n':'')+'Asked '+c.Proposed+(c.Approver?'\nApproved by '+c.Approver:'')+(c.Published?'\nPublished '+c.Published:'')+(c.Answer?'\n'+c.Answer:'')+'\n'+c.Next
  about.className='lines'
  rows.id='record-rows:'+c.ID
  result.id='record-result:'+c.ID
  panel.append(title,about,...ticketLinks('record/'+c.ID.replace(/\.end$/,'')))
  if(c.Notes.length+c.Views.length)panel.append(lines([...c.Notes,...c.Views]))
  panel.append(rows,result)
  ;(closed(c)?group:dest).append(panel)
  if(closed(c)&&c===old[0])dest.append(group)
  setRows(rows.id,c.Sets)
  const offer=(label:string,Action:string,reason?:HTMLInputElement,into:HTMLElement=panel)=>into.append(button(label,title,b=>{
   if(reason&&!reason.reportValidity())return
   let done:RecordChange|undefined
   return act(b,async()=>{
    const undo=Action==='undo',key=c.ID+' '+(reason?.value??'')
    if(undo&&!undoIDs.has(key))undoIDs.set(key,'rec-'+crypto.randomUUID().slice(0,13))
    done=await recordCall(Action,undo?{ID:undoIDs.get(key),Of:c.ID,Reason:reason!.value}:{ID:c.ID,Revision:c.Revision,Reason:reason?.value??''})
    if(reason)drafts.delete(reason.dataset.draft!)
    recentRecords.add(done.ID)
    return done.ID+' · '+done.State+'. '+done.Next
   },async()=>{
    await redrawRecords(role)
    const result=done?.Answers.length?document.getElementById('record-result:'+done.ID):null
    if(result)table(result.id,['Server','Record','Answer'],done!.Answers.map(a=>[a.Server,recordName(a)+'\n'+a.Type,a.Problem?'No usable answer: '+a.Problem:({new:'As approved',old:'Still the old answer',other:'Another answer',none:'No such record',unclear:'No such name. That can be the real answer by now'}[a.State]??a.State)+(a.Values.length?'\n'+a.Values.join('\n'):'')+(a.State!=='new'&&a.TTL?'\nIn caches for up to '+a.TTL+' s':'')]))
   })
  }))
  if(c.May.includes('approve'))offer('Approve these records','approve')
  if(c.May.includes('apply'))offer(c.State==='approved'?'Publish these records':'Compare and continue','apply')
  if(c.May.includes('check'))offer('Ask every server again','check')
  if(c.May.includes('cancel')){
   const {field,wrap}=textField('Reason to cancel '+c.ID,'record-cancel/'+c.ID)
   offer(c.May.includes('approve')?'Reject '+c.ID:'Cancel '+c.ID,'cancel',field,line(panel,wrap))
  }
  if(c.May.includes('undo')&&r.Writes){
   const {field,wrap}=textField('Reason to take back '+c.ID,'record-undo/'+c.ID)
   offer('Ask to take back '+c.ID,'undo',field,line(panel,wrap))
  }
 }
 refocus()
}
async function redrawRecords(role:string){
 await drawRecordChanges(role)
 if(!el('estate').hidden)await refreshEstate()
}
el('records-find').onsubmit=e=>{
 e.preventDefault()
 const term=input('records-term').value.trim()
 void once(submitter(e),async()=>{
  el('records-list').replaceChildren()
  el('records-status').textContent='Reading both zones.'
  try{
   const z=await api('records'+(term?'?q='+encodeURIComponent(term):'')) as ZoneList
   el('records-status').textContent=z.Matches+' of '+z.Total+' record sets'+(term?' match '+term:'')+(z.Sets.length<z.Matches?', and the first '+z.Sets.length+' are shown':'')+'. Read '+z.Checked+'.'+(z.Problems??[]).map(p=>' '+p).join('')
   if(!z.Sets.length)return
   table('records-list',['Record','Lifetime','Values','Kept by','Change'],z.Sets.map(s=>[s.Shown+(s.Shown===s.Name||s.Type==='POLICY'||settingTypes.includes(s.Type)?'':'\n'+s.Name),settingTypes.includes(s.Type)?'':s.TTL+' s',s.Type+'\n'+s.Values.join('\n'),s.Keeper||(s.General?'General settings of the DHCP server. A change here applies to this site only':'Record changes'),'']))
   if(el('records-panel').hidden)return
   const rows=el('records-list').querySelectorAll<HTMLTableRowElement>('tbody tr')
   z.Sets.forEach((s,i)=>{
    if(s.Keeper)return
    const b=button('Change',undefined,()=>{
     const form=(el('records-change') as HTMLFormElement).elements
     for(const [name,value] of Object.entries({action:'set',name:recordName(s),type:s.Type,ttl:settingTypes.includes(s.Type)?'':String(s.TTL),value:s.Values.join('\n')}))(form.namedItem(name) as HTMLInputElement).value=value
     chooseRecordAction()
     ;(el('records-panel') as HTMLDetailsElement).open=true
     ;(form.namedItem('value') as HTMLElement).focus()
    })
    b.setAttribute('aria-label','Change '+s.Shown+' '+s.Type)
    rows[i].cells[4].append(b)
   })
  }catch(err){fail(err,'records-status')}
 })
}
for(const [id,type] of [['find-dhcp','DHCP'],['find-forward','FORWARD']]){
 el(id).onclick=()=>{
  input('records-term').value=type
  ;(el('records-find') as HTMLFormElement).requestSubmit()
 }
}
function chooseRecordAction(){
 const form=(el('records-change') as HTMLFormElement).elements,value=form.namedItem('value') as HTMLTextAreaElement
 const gone=(form.namedItem('action') as HTMLSelectElement).value==='delete'
 el('records-values').hidden=gone
 value.required=!gone
}
chooseRecordAction()
;((el('records-change') as HTMLFormElement).elements.namedItem('action') as HTMLSelectElement).onchange=chooseRecordAction
// A preview belongs to what was checked. A second one replaces it.
let recordPreview=0,netPreview=0
async function checkRecordSheet(rows:string){
 const sequence=++recordPreview,Until=input('records-until').value.trim()
 recordSheet=''
 el('records-submit').hidden=true
 el('records-preview').replaceChildren()
 const c=await recordCall('preview',{Rows:rows,Until})
 if(sequence!==recordPreview)return
 recordSheet=rows
 recordUntil=Until
 recordID='rec-'+crypto.randomUUID().slice(0,13)
 const place=document.createElement('div')
 place.id='records-preview-rows'
 el('records-preview').append(lines([...c.Notes,...c.Views,...(c.Until?['zonectl takes this back at '+c.Until+' without another approval.']:[])]),place)
 setRows(place.id,c.Sets)
 el('records-submit').hidden=false
 message('This is what would change. Give a reason to ask for it.')
}
el('records-change').onsubmit=e=>{
 e.preventDefault()
 const data=new FormData(el('records-change') as HTMLFormElement),get=(k:string)=>String(data.get(k)??'').trim()
 const cell=(v:string)=>'"'+v.replaceAll('"','""')+'"'
 const values=get('action')==='delete'?['']:get('value').split('\n').map(v=>v.trim()).filter(Boolean)
 const rows=['action,name,type,ttl,value',...values.map(v=>[get('action'),get('name'),get('type'),get('action')==='delete'?'':get('ttl'),v].map(cell).join(','))].join('\n')
 void once(submitter(e),()=>checkRecordSheet(rows))
}
el('records-sheet').onsubmit=e=>{
 e.preventDefault()
 void once(submitter(e),async()=>checkRecordSheet(await content('records-csv')))
}
el('records-submit').onsubmit=e=>{
 e.preventDefault()
 const form=el('records-submit') as HTMLFormElement
 void act(submitter(e),async()=>{
  const c=await recordCall('propose',{ID:recordID,Rows:recordSheet,Until:recordUntil,Reason:String(new FormData(form).get('reason'))})
  form.reset()
  form.hidden=true
  recordSheet=''
  input('records-until').value=''
  el('records-preview').replaceChildren()
  ;(el('records-change') as HTMLFormElement).reset()
  chooseRecordAction()
  recentRecords.add(c.ID)
  return c.ID+' waits for approval by another person.'
 },()=>redrawRecords(person.Role))
}
type NetBlock={Domain:string,Prefix:string,Kind:string,Name:string,Owner:string,VLAN?:number,Group?:string,Team?:string[],Reviewers?:string[],Fields?:Record<string,string>,Note?:string}
type NetRow=NetBlock&{Depth:number,Largest?:string,Percent:number,Hosts:string,Ask:boolean,Sites:{Site:string,Devices:number,Percent:number,Problem:string,Saved:string|null,Old:boolean}[]}
type NetDiff={Before?:NetBlock,After?:NetBlock}
type NetRequest={ID:string,Revision:string,Reason:string,State:string,Requester:string,Decider:string,Proposed:string,Decided?:string,Answer:string,Summary:string[],Rows:NetDiff[],Notes:string[],Current:boolean,May:string[]}
type NetReport={Entries:NetRow[],Requests:NetRequest[],Findings:{Where:string,Problem:string,Action:string}[],Next:string}
const netCall=(Action:string,x:{ID?:string,Rows?:string,Revision?:string,Reason?:string}={})=>api('networks',JSON.stringify({Action,ID:'',Rows:'',Revision:'',Reason:'',...x}))
let netSheet=''
let netID='' // stays the same until the request is stored, so a second click asks for nothing new
let netSequence=0
let netTerm='' // the search that the list shows
function resetNetworks(){
 netSequence++
 netSheet=''
 netTerm=''
 el('networks-submit').hidden=true
 chooseNetAction()
}
const netKinds:Record<string,string>={domain:'Routing domain',container:'Container',network:'Network',reserved:'Reserved'}
function netDetails(b:NetBlock){
 return [b.Note??'',...Object.entries(b.Fields??{}).map(([k,v])=>k+': '+v),b.Team?.length?'May ask inside: '+b.Team.join(', '):'',b.Reviewers?.length?'May approve inside: '+b.Reviewers.join(', '):''].filter(Boolean).join('\n')
}
const netVLAN=(b:NetBlock)=>b.VLAN?b.VLAN+(b.Group?'\n'+b.Group:''):''
function netUse(r:NetRow){
 if(r.Kind==='container')return r.Percent+'% assigned\n'+(r.Largest?'Largest free '+r.Largest:'Nothing free')
 if(r.Kind!=='network')return ''
 return [...r.Sites.map(s=>s.Problem?s.Site+': '+s.Problem:s.Devices+' of '+r.Hosts+' in use at '+s.Site+(s.Old?', but that was read '+s.Saved:'')),...(r.Sites.length?[]:['Room for '+r.Hosts+' devices'])].join('\n')
}
// describe lists only what differs between two states of an entry.
function netDiff(d:NetDiff){
 const text=(b:NetBlock)=>({Kind:netKinds[b.Kind]??b.Kind,Name:b.Name,Responsible:b.Owner,VLAN:netVLAN(b).replace('\n',' of '),Details:netDetails(b)}) as Record<string,string>
 const before=d.Before?text(d.Before):undefined,after=d.After?text(d.After):undefined
 const show=(x?:Record<string,string>,other?:Record<string,string>)=>x?Object.entries(x).filter(([k,v])=>v&&(!other||other[k]!==v)).map(([k,v])=>k+': '+v).join('\n')||(other?'As shown beside':'In the plan'):'Not in the plan'
 const b=(d.After??d.Before)!
 return [b.Domain+(b.Prefix?'\n'+b.Prefix:''),!before?'New':!after?'Removed':'Changed',show(before,after),show(after,before)]
}
const netRows=(id:string,rows:NetDiff[],read?:(all:boolean)=>void)=>pages(id,['Network','Change','Now','After approval'],rows,netDiff,read)
function drawNetworkList(r:NetReport,query:string){
 el('networks-next').textContent=query?(r.Entries.length?r.Entries.length+' entries match '+query+'.':'No entry of the network plan matches. That does not show that an address is free.'):r.Next
 const shown=r.Entries.slice(0,pageRows)
 el('networks-list').replaceChildren()
 if(shown.length){
  table('networks-list',['Network','Name and owner','VLAN','Use','Details','Change'],shown.map(e=>['\u2003'.repeat(query?0:e.Depth)+(e.Prefix||e.Domain)+(query&&e.Prefix?'\n'+e.Domain:'')+(e.Kind==='network'?'':'\n'+'\u2003'.repeat(query?0:e.Depth)+netKinds[e.Kind]),[e.Name,e.Owner].filter(Boolean).join('\n'),netVLAN(e),netUse(e),netDetails(e),'']))
  const lines=el('networks-list').querySelectorAll<HTMLTableRowElement>('tbody tr')
  shown.forEach((e,i)=>{
   if(!e.Ask)return
   lines[i].cells[5].append(button('Choose '+(e.Prefix||e.Domain),undefined,()=>{
    const form=(el('networks-change') as HTMLFormElement).elements
    ;(form.namedItem('domain') as HTMLInputElement).value=e.Domain
    ;(form.namedItem('prefix') as HTMLInputElement).value=e.Prefix
    ;(form.namedItem('action') as HTMLSelectElement).value=e.Kind==='container'?'next':e.Prefix?'split':'add'
    chooseNetAction()
    ;(el('networks-panel') as HTMLDetailsElement).open=true
    ;(form.namedItem('action') as HTMLSelectElement).focus()
   }))
  })
 }
 if(r.Entries.length>pageRows){const p=document.createElement('p');p.textContent='The first '+pageRows+' of '+r.Entries.length+' entries are shown. Search for the others.';el('networks-list').append(p)}
}
const readNetworks=(query='')=>api('networks'+(query?'?q='+encodeURIComponent(query):'')) as Promise<NetReport>
async function findNetworks(query:string){
 const sequence=++netSequence
 const r=await readNetworks(query)
 if(sequence!==netSequence)return
 netTerm=query
 drawNetworkList(r,query)
}
async function drawNetworks(){
 const sequence=++netSequence,query=netTerm
 const [r,found]=await Promise.all([readNetworks(),query?readNetworks(query):undefined])
 if(sequence!==netSequence)return
 drawNetworkList(found??r,found?query:'')
 el('networks-findings-title').hidden=!r.Findings.length
 el('networks-findings').replaceChildren()
 if(r.Findings.length)pages('networks-findings',['Where','Observation','Next action'],r.Findings,f=>[f.Where,f.Problem,f.Action])
 el('networks-requests-title').hidden=!r.Requests.length
 const refocus=keepFocus(),dest=el('networks-requests'),place=remember(dest)
 dest.replaceChildren()
 for(const c of r.Requests){
  const panel=document.createElement('details'),title=document.createElement('summary'),about=document.createElement('p'),rows=document.createElement('div')
  panel.id='network:'+c.ID // no request ID contains a colon
  title.id='network-title:'+c.ID
  place(panel,c.May.filter(x=>x==='approve').join())
  title.textContent=c.ID+' · '+c.State+' · '+c.Requester
  about.textContent=c.Reason+'\n'+c.Summary.join('.\n')+'.\nAsked '+c.Proposed+(c.Decided?'\nDecided '+c.Decided+' by '+c.Decider+(c.Answer?'. '+c.Answer:''):c.Current?'':'\nThe plan changed after this request was made. Withdraw it and ask again.')
  rows.id='network-rows:'+c.ID
  panel.append(title,about,...ticketLinks('net/'+c.ID))
  if(c.Notes.length)panel.append(lines(c.Notes))
  panel.append(rows)
  dest.append(panel)
  const wait=document.createElement('p')
  wait.textContent='Show all entries before you approve.'
  let approve:HTMLButtonElement|undefined,all=true
  const allow=()=>{wait.hidden=all;if(approve)approve.disabled=!all}
  if(c.Rows.length)netRows(rows.id,c.Rows,done=>{all=done;allow()})
  else rows.textContent='The entries of this long request are not shown any more. The exported history has them.'
  const decide=(label:string,action:string,reason?:HTMLInputElement)=>{
   const b=button(label,title,b=>{
    if(reason&&!reason.reportValidity())return
    return act(b,async()=>{
     await netCall(action,{ID:c.ID,Revision:c.Revision,Reason:reason?.value??''})
     if(reason)drafts.delete(reason.dataset.draft!)
     return c.ID+(action==='approve'?' is approved. The network plan has changed. Nothing changed at the DNS and DHCP servers.':' is withdrawn.')
    },redrawNetworks)
   })
   panel.append(b)
   return b
  }
  if(c.May.includes('approve')){
   panel.append(wait)
   approve=decide('Approve this change of the plan','approve')
   allow()
  }
  if(c.May.includes('withdraw')){
   const {field,wrap}=textField('Reason to withdraw '+c.ID,'network/'+c.ID)
   panel.append(wrap)
   decide(c.May.includes('approve')?'Reject '+c.ID:'Withdraw '+c.ID,'withdraw',field)
  }
 }
 refocus()
}
async function redrawNetworks(){
 await drawNetworks()
 if(!el('estate').hidden)await refreshEstate()
}
// Show only the fields that an action uses.
function chooseNetAction(){
 const form=el('networks-change') as HTMLFormElement,field=(name:string)=>form.elements.namedItem(name) as HTMLInputElement|HTMLSelectElement
 const action=field('action').value
 el('networks-where').textContent=({next:'Container to take it from',merge:'Prefix of the merged network',add:'Prefix, empty for a routing domain'} as Record<string,string>)[action]??'Prefix'
 const show=(name:string,on:boolean)=>{const f=field(name);(f.closest('label') as HTMLElement).hidden=!on;if(!on)f.value='';(f as HTMLInputElement).required=on&&name==='length'}
 show('length',action==='next'||action==='split')
 for(const name of ['kind','name','owner','vlan','group','team','reviewers','fields','note'])show(name,action!=='remove'&&!(action==='split'&&name==='kind'))
}
chooseNetAction()
;((el('networks-change') as HTMLFormElement).elements.namedItem('action') as HTMLSelectElement).onchange=chooseNetAction
async function checkNetworks(rows:string){
 const sequence=++netPreview
 netSheet=''
 el('networks-submit').hidden=true
 el('networks-preview').replaceChildren()
 const c=await netCall('preview',{Rows:rows}) as NetRequest
 if(sequence!==netPreview)return
 netSheet=rows
 netID='net-'+crypto.randomUUID().slice(0,13)
 const text=document.createElement('p'),place=document.createElement('div')
 text.textContent=[...c.Summary,...c.Notes].join('\n')
 text.className='lines'
 place.id='networks-preview-rows'
 el('networks-preview').append(text,place)
 pageSizes.delete(place.id)
 netRows(place.id,c.Rows)
 el('networks-submit').hidden=false
 message('This is what would change. Give a reason to ask for approval.')
}
el('networks-change').onsubmit=e=>{
 e.preventDefault()
 const data=[...new FormData(el('networks-change') as HTMLFormElement)].map(([k,v])=>[k,String(v)])
 const cell=(v:string)=>'"'+v.replaceAll('"','""')+'"'
 void once(submitter(e),()=>checkNetworks([data.map(x=>cell(x[0])),data.map(x=>cell(x[1]))].map(x=>x.join(',')).join('\n')))
}
el('networks-sheet').onsubmit=e=>{
 e.preventDefault()
 void once(submitter(e),async()=>checkNetworks(await content('networks-csv')))
}
el('networks-submit').onsubmit=e=>{
 e.preventDefault()
 const form=el('networks-submit') as HTMLFormElement
 void act(submitter(e),async()=>{
  const c=await netCall('propose',{ID:netID,Rows:netSheet,Reason:String(new FormData(form).get('reason'))}) as NetRequest
  form.reset()
  form.hidden=true
  netSheet=''
  el('networks-preview').replaceChildren()
  ;(el('networks-change') as HTMLFormElement).reset()
  chooseNetAction()
  return c.ID+' waits for approval by another person.'
 },redrawNetworks)
}
el('networks-find').onsubmit=e=>{
 e.preventDefault()
 void once(submitter(e),()=>findNetworks(input('networks-term').value.trim()))
}
el('networks-download').onclick=()=>once(el('networks-download'),async()=>{
 const {Sheet}=await api('networksheet') as {Sheet:string}
 save('networks.csv','text/csv',Sheet)
})
type Renumbering={From:string,To:string,Checked:string,Ready:boolean,Problems:string[],Notes:string[],Devices:{Name:string,Device:string,Owner:string,From:string,To:string,State:string,Change?:string,Note?:string}[],Dynamic:number,Room:number,Records:{Zone:string,Name:string,Type:string,TTL:number,From:string,To:string,Note?:string}[],Settings:string[],Steps:{When:string,What:string}[],Leases:number,LastLease?:string}
function resetRenumber(){
 for(const id of ['renumber-status','renumber-problems','renumber-steps','renumber-devices','renumber-records','renumber-notes'])el(id).replaceChildren()
}
el('renumber-form').onsubmit=e=>{
 e.preventDefault()
 void once(submitter(e),async()=>{
  resetRenumber()
  el('renumber-status').textContent='Reading both networks.'
  try{
   const r=await api('renumber',JSON.stringify({Target:String(new FormData(el('renumber-form') as HTMLFormElement).get('Target'))})) as Renumbering
   const list=(id:string,items:string[])=>el(id).replaceChildren(...items.map(text=>{const li=document.createElement('li');li.textContent=text;return li}))
   const moved=r.Devices.filter(d=>d.State==='moved').length
   el('renumber-status').textContent=(r.Ready?'Nothing known stands against the move from ':'Not ready to move from ')+r.From+' to '+r.To+'. '+moved+' of '+r.Devices.length+' devices with a fixed address have moved. '+r.Leases+(r.Leases===1?' active lease':' active leases')+' and '+r.Records.length+(r.Records.length===1?' record':' records')+' still use the old network.'+(r.LastLease?' The last lease ends '+r.LastLease+'.':'')+' Checked '+r.Checked+'.'
   list('renumber-problems',r.Problems)
   table('renumber-steps',['When','What to do'],r.Steps.map(s=>[s.When,s.What]))
   if(r.Devices.length)pages('renumber-devices',['Device','Now','New address','State','Note'],r.Devices,d=>[(d.Name||'No name')+'\n'+d.Device+(d.Owner?'\n'+d.Owner:''),d.From,d.To||'None',d.State,[d.Note??'',d.Change?'Managed by zonectl as '+d.Change:''].filter(Boolean).join('\n')])
   if(r.Records.length)pages('renumber-records',['Record','Lifetime','Now','New value','Note'],r.Records,x=>[x.Name+'\n'+x.Type,x.TTL+' s',x.From,x.To||'Decide by hand',x.Note??''])
   list('renumber-notes',[...r.Settings,...r.Notes])
  }catch(err){fail(err,'renumber-status')}
 })
}
function drawDomains(d:DomainReport,role:string){
 el('domains-next').textContent=d.Next+(d.Checked?' Last check '+d.Checked+'.':'')
 el('domains-tools').hidden=role!=='operator'
 const signed=(c:DomainCheck)=>{
  const parent=c.Parents.find(p=>!p.Problem),own=c.Servers.find(s=>!s.Problem)
  if(!parent||!own)return 'Unknown'
  if(!parent.DS.length)return own.Keys?'Signed, not linked':'Not signed'
  return own.Linked.length?'Signed and linked':'Broken'
 }
 const answered=(list:{Problem:string}[])=>list.filter(x=>!x.Problem).length+' of '+list.length+' answered'
 if(d.Domains.length)table('domains-list',['Domain','Responsible','Registration ends','Parent servers','Domain servers','DNSSEC'],d.Domains.map(({Name,Registration:r,Check:c})=>[
  Name,r?r.Owner+'\n'+r.Registrar:'Nobody recorded',
  (c?.Registry?.Expires?c.Registry.Expires+' (registry)':r?r.Expires+' (register)':'Unknown')+(r?'\n'+({automatic:'Renews automatically',manual:'Renewed by hand',ending:'Will not be renewed'}[r.Renewal]??r.Renewal):''),
  c?answered(c.Parents):'Not watched',c?answered(c.Servers):'Not watched',c?signed(c):'Not watched']))
 else el('domains-list').replaceChildren()
 el('domains-open-title').hidden=!d.Alerts.length
 if(d.Alerts.length)table('domains-alerts',['Domain and owner','Level','Problem','What to do','Status'],d.Alerts.map(a=>[a.Domain+'\n'+a.Owner,a.Level,a.Problem,a.State==='open'?a.Action:'',
  a.State==='fixed'?'Fixed '+a.Fixed:'Open since '+a.Since+(a.Confirmed?'':'\nThe last check could not confirm it')]))
 else el('domains-alerts').replaceChildren()
}
type KeyStep={Do:string,Text:string,Until?:string,Parent:string[]|null,Needs:boolean}
type KeyChange={ID:string,Revision:string,Zone:string,Kind:string,Reason:string,State:string,Step:string,Requester:string,Approver:string,Proposed:string,Until?:string,Answer?:string,New?:{DS:string},Old:{DS:string}[],May:string[],Next:KeyStep,Sheet:string}
type SignedZone={Text:string,Sheet:string,May:string[],KeyProblem:string,Check:{Name:string,Validation?:string,Parents:{Server:string,Problem:string,DS:string[]}[],Servers:{Server:string,Problem:string,Published:string[],Data:string[]}[]}}
type SigningReport={Checked:string,Zones:SignedZone[],Changes:KeyChange[],Next:string}
const keyKinds:Record<string,string>={sign:'Sign this domain',roll:'Replace its key',unsign:'End signing'}
let keyID='key-'+crypto.randomUUID().slice(0,13) // stays the same until the request is stored or changed
let signingSequence=0
function resetSigning(){
 signingSequence++
 for(const list of el('signing-form').querySelectorAll('select'))list.replaceChildren()
 el('signing-panel').hidden=true
}
const keyTags=(list:string[])=>list.map(ds=>ds.split(' ')[0]).join(', ')||'None'
function dsText(sheet:string){
 const box=document.createElement('div'),about=document.createElement('p'),code=document.createElement('pre')
 const rows=sheet.trim().split('\n').slice(1).map(r=>r.split(','))
 about.textContent='For the parent zone. Give this to whoever keeps it, or use the sheet with a record change there.'
 code.textContent=rows.map(r=>r[0]==='delete'?r[1]+' has no DS record':r[1]+' DS '+r[4]).join('\n')+'\n\n'+sheet.trim()
 box.append(about,code)
 return box
}
async function drawSigning(){
 const sequence=++signingSequence
 el('signing-next').textContent='Asking every name server, the parent zone and the validating resolver.'
 const r=await api('signing') as SigningReport
 if(sequence!==signingSequence)return
 el('signing-next').textContent=r.Next+' Checked '+r.Checked+'.'
 const refocus=keepFocus(),place=remember(el('signing-changes'))
 el('signing-changes').replaceChildren()
 for(const c of r.Changes){
  const panel=document.createElement('details'),title=document.createElement('summary'),about=document.createElement('p'),next=document.createElement('p')
  panel.id='key:'+c.ID // no ID contains a colon
  title.id='key-title:'+c.ID
  place(panel,['verified','stopped','cancelled','abandoned'].includes(c.State)?'':c.State+' '+c.Step)
  title.textContent=[c.Zone,keyKinds[c.Kind]??c.Kind,c.State,c.ID].join(' · ')
  about.className='lines'
  about.textContent=c.Requester+': '+c.Reason+'\nAsked '+c.Proposed+(c.Approver?'\nApproved by '+c.Approver:'')+(c.Old.length?'\nKey before '+keyTags(c.Old.map(k=>k.DS)):'')+(c.New?'\nNew key '+keyTags([c.New.DS]):'')+(c.Answer?'\n'+c.Answer:'')
  next.textContent=c.Next.Text
  panel.append(title,about,...ticketLinks('key/'+c.ID),next)
  if(c.Sheet)panel.append(dsText(c.Sheet))
  const offer=(label:string,Action:string,reason?:HTMLInputElement,into:HTMLElement=panel)=>into.append(button(label,title,b=>{
   if(reason&&!reason.reportValidity())return
   return act(b,async()=>{
    const done=await api('signing',JSON.stringify({Action,ID:c.ID,Zone:'',Kind:'',Revision:c.Revision,Reason:reason?.value??''})) as KeyChange
    if(reason)drafts.delete(reason.dataset.draft!)
    return done.ID+' · '+done.State+'. '+done.Next.Text
   },redrawSigning)
  }))
  if(c.May.includes('approve'))offer('Approve this key change','approve')
  if(c.May.includes('next'))offer('Take the next step','next')
  if(c.May.includes('check'))offer('Look again','check')
  for(const [action,label] of [['stop','Go back to the state before'],['abandon','Give up and leave the keys as they are'],['cancel',c.May.includes('approve')?'Reject this key change':'Cancel this key change']])if(c.May.includes(action)){
   const {field,wrap}=textField(label+', reason','key-'+action+'/'+c.ID)
   offer(label,action,field,line(panel,wrap))
  }
  el('signing-changes').append(panel)
 }
 el('signing-zones').replaceChildren()
 for(const z of r.Zones){
  const title=document.createElement('h3'),about=document.createElement('p'),rows=document.createElement('div')
  title.textContent=z.Check.Name
  about.textContent=[z.Text,z.KeyProblem].filter(Boolean).join(' ')
  rows.id='signing-rows:'+z.Check.Name
  el('signing-zones').append(title,about,rows)
  if(z.Sheet)el('signing-zones').append(dsText(z.Sheet))
  table(rows.id,['Server','Keys it names','Keys that sign'],[
   ...z.Check.Parents.map(p=>['Parent '+p.Server,p.Problem||keyTags(p.DS),'']),
   ...z.Check.Servers.map(s=>['Name server '+s.Server,s.Problem||keyTags(s.Published),s.Problem?'':keyTags(s.Data)])])
 }
 const can=r.Zones.filter(z=>z.May.length),form=(el('signing-form') as HTMLFormElement).elements
 const zone=form.namedItem('zone') as HTMLSelectElement,kind=form.namedItem('kind') as HTMLSelectElement
 const fill=(s:HTMLSelectElement,list:[string,string][])=>{const old=s.value;s.replaceChildren(...list.map(([v,text])=>new Option(text,v)));if(list.some(([v])=>v===old))s.value=old}
 const kinds=()=>fill(kind,(can.find(z=>z.Check.Name===zone.value)?.May??[]).map(k=>[k,keyKinds[k]]))
 el('signing-panel').hidden=!can.length
 fill(zone,can.map(z=>[z.Check.Name,z.Check.Name]))
 zone.onchange=kinds
 kinds()
 refocus()
}
el('signing-form').oninput=()=>{keyID='key-'+crypto.randomUUID().slice(0,13)}
// The servers can take long to answer, or fail to. That says nothing about the
// action before it.
const redrawSigning=()=>drawSigning().catch(e=>fail(e,'signing-next'))
el('signing-read').onclick=()=>once(el('signing-read'),redrawSigning)
el('signing-form').onsubmit=e=>{
 e.preventDefault()
 const form=el('signing-form') as HTMLFormElement,data=new FormData(form)
 void act(submitter(e),async()=>{
  const c=await api('signing',JSON.stringify({Action:'propose',ID:keyID,Zone:String(data.get('zone')),Kind:String(data.get('kind')),Revision:'',Reason:String(data.get('reason'))})) as KeyChange
  keyID='key-'+crypto.randomUUID().slice(0,13)
  form.reset()
  return c.ID+' waits for approval by another person.'
 },redrawSigning)
}
el('domains-check').onclick=()=>once(el('domains-check'),async()=>{
 message('Asking the configured parent and domain servers.')
 drawDomains(await api('delegation','{"Check":"now"}') as DomainReport,'operator')
 message(!el('domains-list').childElementCount?'There was nothing to check. Save a domain register, or configure the domains to watch.':'Delegation checked. The results are in the table.')
})
el('domains-form').onsubmit=e=>{
 e.preventDefault()
 void once(submitter(e),async()=>{
  drawDomains(await api('register',await content('domains-csv')) as DomainReport,'operator')
  ;(el('domains-form') as HTMLFormElement).reset()
  message('Domain register saved.')
 })
}
type FreezeEntry={ID:string,Reason:string,By:string,From:string,Until:string,LiftedBy?:string,LiftedCause?:string}
type ScheduleEntry={ID:string,Revision:string,By:string,Start:string,Until:string,After?:{ID:string,State:string}[],State:string,Attempts:number,Last?:string}
type WindowReport={Now:string,Active:FreezeEntry|null,Freezes:FreezeEntry[],Schedules:ScheduleEntry[]}
// Accept minutes or seconds, always with an explicit UTC marker.
function utc(value:string){
 const match=/^(\d{4}-\d\d-\d\dT\d\d:\d\d)(:\d\d)?Z$/.exec(value.trim())
 if(!match||Number.isNaN(Date.parse(value.trim())))throw Error('Enter UTC times such as 2026-12-24T22:00Z.')
 return match[1]+(match[2]??':00')+'Z'
}
// The part after # identifies a person even if the account was renamed.
const samePerson=(a:string,b:string)=>a.includes('#')&&b.includes('#')?a.split('#')[1]===b.split('#')[1]:a===b
// A freeze starts and ends by the clock, so its text must not wait for a reload.
let freezes:FreezeEntry[]=[]
function drawFreezeNow(){
 const at=now(),open=freezes.filter(f=>!f.LiftedBy)
 const active=open.filter(f=>Date.parse(f.From)<=at&&at<Date.parse(f.Until)).sort((a,b)=>Date.parse(b.Until)-Date.parse(a.Until))[0]
 const next=open.filter(f=>Date.parse(f.From)>at).sort((a,b)=>Date.parse(a.From)-Date.parse(b.From))[0]
 put('freeze-now',active?'New changes are frozen until '+active.Until+'. '+active.Reason:next?'No freeze is in force now. The next one starts at '+next.From+'. '+next.Reason:'No freeze is in force.')
 document.querySelectorAll<HTMLElement>('[data-freeze]').forEach(x=>{
  const f=freezes.find(f=>f.ID===x.dataset.freeze)
  const text=f&&freezeState(f)
  if(text&&x.textContent!==text)x.textContent=text
 })
}
const freezeState=(f:FreezeEntry)=>f.LiftedBy?'Lifted by '+f.LiftedBy+'\n'+f.LiftedCause:Date.parse(f.From)>now()?'Planned':now()<Date.parse(f.Until)?'In force':'Ended'
setInterval(()=>{if(windows)drawFreezeNow()},5000)
let windows:WindowReport|undefined
const openSchedule=(s:ScheduleEntry)=>['waiting','running'].includes(s.State)
// All that is open is shown, and of the rest only the end of the list.
function drawWindows(role:string){
 const w=windows
 el('freeze-panel').hidden=!['operator','approver'].includes(role)
 const refocus=keepFocus()
 for(const id of ['freeze-list','schedule-list','windows-note'])el(id).replaceChildren()
 freezes=w?.Freezes??[]
 if(!w)return
 drawFreezeNow()
 const ahead=w.Freezes.filter(f=>!f.LiftedBy&&Date.parse(f.Until)>now()),lifted=w.Freezes.filter(f=>f.LiftedBy).slice(-20)
 const shown=w.Freezes.filter(f=>ahead.includes(f)||lifted.includes(f))
 if(shown.length){
  table('freeze-list',['Freeze','Reason','Set by','Status'],shown.map(f=>[f.From+'\n'+f.Until,f.Reason,f.By,'']))
  const rows=el('freeze-list').querySelectorAll<HTMLTableRowElement>('tbody tr')
  shown.forEach((f,i)=>{
   // Only this part changes with the clock. The button beside it stays.
   const state=document.createElement('span')
   state.dataset.freeze=f.ID
   state.textContent=freezeState(f)
   const cell=rows[i].cells[3]
   cell.append(state)
   if(f.LiftedBy||role!=='approver')return
   const {field,wrap}=textField('Reason to lift','lift/'+f.ID)
   rows[i].cells[0].id='freeze:'+f.ID
   cell.append(document.createElement('br'),wrap,button('Lift this freeze',rows[i].cells[0],b=>{
    if(!field.reportValidity())return
    return act(b,async()=>{
     await api('unfreeze',JSON.stringify({ID:f.ID,Reason:field.value}))
     drafts.delete('lift/'+f.ID)
     return 'Freeze lifted.'
    })
   }))
  })
 }
 const last=w.Schedules.filter(s=>!openSchedule(s)).slice(-20),plans=w.Schedules.filter(s=>openSchedule(s)||last.includes(s))
 if(plans.length)table('schedule-list',['Scheduled change','Window','Set by','Status'],plans.map(s=>[s.ID,s.Start+'\n'+s.Until,s.By,s.State+(s.After?.length?', after '+s.After.map(n=>n.ID+' is '+n.State).join(', '):'')+(s.Attempts?', attempt '+s.Attempts:'')+(s.Last?'\n'+s.Last:'')]))
 const hidden=[[w.Freezes.length-shown.length,'earlier freeze','earlier freezes'],[w.Schedules.length-plans.length,'earlier schedule','earlier schedules']] as [number,string,string][]
 const names=hidden.filter(([n])=>n>0).map(([n,one,many])=>n+' '+(n===1?one:many))
 if(names.length)el('windows-note').textContent='Not shown here: '+names.join(' and ')+'. The exported history has them all.'
 refocus()
}
let freezeID='freeze-'+crypto.randomUUID() // stays the same until the freeze is stored or changed
el('freeze-form').oninput=()=>{freezeID='freeze-'+crypto.randomUUID()}
el('freeze-form').onsubmit=e=>{
 e.preventDefault()
 const form=el('freeze-form') as HTMLFormElement,data=new FormData(form)
 void act(submitter(e),async()=>{
  await api('freeze',JSON.stringify({ID:freezeID,From:utc(String(data.get('From'))),Until:utc(String(data.get('Until'))),Reason:String(data.get('Reason'))}))
  freezeID='freeze-'+crypto.randomUUID()
  form.reset()
  return 'Freeze recorded.'
 })
}
// dress shows the parts of the page that this person can use at this site.
function dress(user:any){
 signedIn('Signed in as '+user.ID+' ('+user.Role+')')
 const operator=user.Role==='operator'
 el('live-presets').hidden=!operator
 el('pd-capacity').hidden=!user.IPv6
 el('import').hidden=!operator
 el('plan-title').textContent=operator?'Compare an address plan':'Address plan'
 el('netbox').hidden=!operator||!user.PlanSource
 el('save-csv').hidden=!!user.PlanSource
 el('plan-owner').textContent=user.PlanSource
 el('export').hidden=!operator
 el('move').hidden=!user.Move
 el('renumber').hidden=!operator
 el('networks').hidden=!user.Networks
 el('signing').hidden=!user.Signing
 el('views').hidden=!user.Views
 el('validator').hidden=!user.Validation
 el('ipv6').hidden=!user.IPv6
 el('identifier').textContent=user.Identifier
 policyZone=user.Policy??''
 canForget=!!user.Access
 const zones=(user.Zones??[]) as string[]
 el('records-hint').hidden=!user.Policy&&!user.Access&&!user.DHCP&&!zones.length
 for(const [id,on] of [['find-dhcp',user.DHCP],['find-forward',user.Access]] as const)el(id).hidden=!on
 el('records-hint').textContent=[zones.length?'This site also looks after '+zones.join(', ')+'. Write names there in full, such as www.'+zones[0]:'',user.Policy?'To block or allow a name of others, choose the type POLICY and one of the values block, empty, allow, drop, tcp or redirect ADDRESS.':'',user.Access?'To change who may ask the resolver, choose the name resolver, the type ACCESS and a network as value.':'',
  user.Forwarding?'To let the resolver ask certain servers for a zone, choose the type FORWARD and values such as authority ADDRESS or resolver ADDRESS.':'',
  user.DHCP?'To change what devices get, find the DHCP settings above and choose Change. A new option has the type DHCP and its name in Kea, such as ntp-servers.':''].filter(Boolean).join(' ')
 for(const [on,type] of [[user.Policy,'POLICY'],[user.Access,'ACCESS'],[user.Forwarding,'FORWARD'],[user.DHCP,'DHCP']] as const){
  const list=el('record-types'),old=[...list.querySelectorAll('option')].find(o=>o.value===type)
  if(on&&!old)list.append(new Option(type,type))
  if(!on)old?.remove()
 }
 moveUser=user
 if(restoreRole!==user.Role)resetRestore(user.Role)
 const s=current?.Snapshot,network=s?.Network
 const readOnly=(s?.DNS&&!s.ZoneUpdates)||s?.DHCPServer||network?.DDNS||(network?.HA||s?.Peer)&&!s?.Peer?.Updates||network?.Restricts?.length||s?.Peer?.Network.Restricts?.length
 actionRole=readOnly?undefined:user.Role
 el('observer').hidden=actionRole!=='observer'
 el('request-panel').hidden=actionRole!=='requester'
 el('bulk-panel').hidden=actionRole!=='requester'
 offerTemplates(user.Templates??[])
}
let person:{ID:string,Role:string}={ID:'',Role:''}
let actionRole:string|undefined // empty if zonectl only reads this site
let changeSequence=0
// changes reads what this person can do and what waits for them, and is done when
// the list of device changes is drawn. Every other part loads by itself, so one
// that is slow or fails takes nothing else with it. rest ends when all of them
// have ended. Parts that ask live servers are read only with everything.
async function changes(everything=false){
 const sequence=++changeSequence
 const user=await api('identity')
 if(sequence!==changeSequence&&!everything)return {rest:Promise.resolve([] as unknown[])}
 person=user
 dress(user)
 const loaded=loadSequence,part=(place:string,run:()=>Promise<unknown>)=>run().catch(e=>fail(e,place))
 const linked=readTickets(user.Tickets) // Several lists show links to tickets.
 const rest=[part('records-next',async()=>{await linked;await drawRecordChanges(user.Role)})]
 if(everything){
  if(user.Networks)rest.push(part('networks-next',async()=>{await linked;await drawNetworks()}))
  if(user.IPv6)rest.push(loadV6())
  if(user.Views)rest.push(part('viewResults',async()=>{
   const list=await api('views') as ViewResult[]
   if(loaded!==loadSequence)return
   views=list
   drawViews()
   drawnPhase=phase()
  }))
  if(user.Validation)rest.push(part('decision',async()=>{
   el('chain').replaceChildren()
   const status=await api('validation')
   el('decision').textContent=(status.Ready?'Validated at '+status.Source.Location:status.Source.Problem)+' · '+status.Source.Observed
   table('chain',['Parent DS tags','Child DNSKEY tags','Matching tags','Active signatures','Resolver'],[[status.ParentTags,status.PublishedTags,status.MatchedTags,status.SigningTags].map(list=>list?.join(', ')||'None observed').concat(status.ResolverStatus||'Unavailable')])
  }))
  rest.push(part('domains-next',async()=>drawDomains(await api('domains') as DomainReport,user.Role)))
  // Silent name servers take seconds, so nothing else waits for this look.
  if(user.Signing)void linked.then(redrawSigning)
 }else if(!el('estate').hidden)rest.push(refreshEstate())
 const [list,frame]=await Promise.all([
  api('changes') as Promise<Work[]>,
  (api('windows') as Promise<WindowReport>).catch(e=>e as Error),
  linked])
 if(sequence===changeSequence){
  work=list
  windows=frame instanceof Error?undefined:frame
  drawWindows(user.Role)
  if(frame instanceof Error)fail(frame,'freeze-now')
  drawBatches(work,actionRole)
  await drawWork()
 }
 return {rest:Promise.all(rest)}
}
const closedStates=['retired','cancelled','superseded']
// A finished change needs nothing from anyone now. Its device is in use, or it
// has ended. Only some of them are listed.
const finished=(w:Work)=>w.State==='verified'||closedStates.includes(w.State)
const finishedStep=100
let work:Work[]=[]
let finishedShown=finishedStep
const revealed=new Set<string>() // finished changes that this person asked for
// drawWork draws the list. A site can have thousands of changes, so an entry gets
// its content only when it is opened.
async function drawWork(){
 drawPublished()
 const dest=el('proposals'),refocus=keepFocus(),place=remember(dest),waiting:Promise<unknown>[]=[]
 const old=[...work.filter(w=>w.State==='verified'),...work.filter(w=>closedStates.includes(w.State))]
 const listed=old.filter((w,i)=>i<finishedShown||revealed.has(w.Plan.ID))
 dest.replaceChildren()
 for(const w of [...work.filter(w=>!finished(w)),...listed]){
  const panel=document.createElement('details'),title=document.createElement('summary')
  panel.id='change-'+w.Plan.ID
  title.id='title-'+w.Plan.ID
  title.textContent=w.Plan.Claim.Name+' · '+w.Plan.Claim.Address+' · '+w.State
  panel.append(title)
  dest.append(panel)
  let filled:Promise<unknown>|undefined
  const fill=()=>filled??=fillChange(panel,title,w,place)
  title.onclick=fill // before the entry opens
  panel.ontoggle=()=>{if(panel.open)void fill()}
  place(panel)
  if(panel.open)waiting.push(fill())
 }
 const left=old.length-listed.length
 if(left)dest.append(button('Show '+Math.min(finishedStep,left)+' more of '+old.length+' finished changes',undefined,()=>{finishedShown+=finishedStep;return drawWork()}))
 put('changes-note',[ticketNote,left?listed.length+' of '+old.length+' finished changes are listed. Search for a device to open its change.':''].filter(Boolean).join(' '))
 refocus()
 await Promise.all(waiting)
}
function openChange(id:string){
 if(!work.some(w=>w.Plan.ID===id))return false
 if(!document.getElementById('change-'+id)){revealed.add(id);void drawWork()}
 const panel=el('change-'+id) as HTMLDetailsElement
 panel.open=true
 panel.querySelector('summary')?.focus()
 panel.scrollIntoView({block:'start'})
 return true
}
// Each hold has its own readback in the same transaction. Never use an
// older attempt, the client verification, or the current inventory as proof.
function releaseDNS(check:HistoryEvent,read:HistoryEvent|undefined,plan:Work['Plan']){
 const result=document.createElement('div')
 result.className='release-dns'
 result.textContent='DNS answers unavailable for this release check. The cache deadline allows time for earlier replies.'
 const site=current?.Snapshot.Scope
 const snap=read?.Body?.Snapshot as InventoryReport['Snapshot']|undefined
 if(!site||!snap?.Scope||!read||!['retirement-readback','reuse-check'].includes(read.Kind)||
   check.Body.ID!==plan.ID||read.Body.ID!==plan.ID||read.Actor!==check.Actor||
   !['Tenant','Site','View'].every(k=>site[k]&&snap.Scope[k]===site[k])||
   !Array.isArray(snap.Answers)||snap.Answers.length!==4)return result
 const when=Date.parse(check.Occurred)
 const claim=plan.Claim,forward=claim.Address.includes(':')?'AAAA':'A',ptr=reverseName(claim.Address)
 const rows:string[]=[]
 for(const system of ['authority','resolver']){
  for(const type of [forward,'PTR']){
   const answer=snap.Answers.find(a=>a.Source?.System===system&&a.Type===type&&a.Name===(type==='PTR'?ptr:claim.Name))
   if(!answer)return result
   const src=answer.Source
   if(src.Location!==site.Site+'/'+site.View||src.Problem||!src.Observed||src.Observed.startsWith('0001-')||
      !(Date.parse(src.Observed)<=when&&when<Date.parse(src.Expires))||!answer.Status)return result
   const values=answer.Values?.join(', ')
   rows.push([system,type,answer.Status,values,src.Observed].filter(Boolean).join(' · '))
  }
 }
 result.textContent='DNS at this release check. The cache deadline allows time for earlier replies.'
 result.append(lines(rows))
 return result
}
async function fillChange(panel:HTMLElement,title:HTMLElement,{Plan:p,State:state,Revision}:Work,place:(d:HTMLDetailsElement)=>void){
 const info=document.createElement('p'),revision=document.createElement('code'),steps=document.createElement('div')
 info.textContent=p.Requester+' requested '+p.Claim.Device+' for '+p.Claim.Owner+' until '+p.RetireOn+'. '+(p.Retirement?'Reason for the retirement: ':'')+p.Reason
 revision.textContent='Revision '+Revision
 steps.id='steps-'+p.ID
 panel.append(info,...ticketLinks(p.ID),revision,steps)
 table(steps.id,['Service','Target','Before','After','Recovery'],p.Steps.map(s=>[s.Provider,s.Target,s.Before,s.After,s.Recovery]))
 const evidence=document.createElement('details'),log=document.createElement('div'),about=document.createElement('summary')
 about.textContent='View change history and observations'
 evidence.append(about,log)
 panel.append(evidence)
 const events=()=>api('evidence?id='+encodeURIComponent(p.ID)) as Promise<HistoryEvent[]>
 let historyRead=0
 evidence.ontoggle=async()=>{
  const read=++historyRead
  if(!evidence.open)return
  log.textContent='Loading change history…'
  try{
   const history=await events()
   if(read===historyRead&&evidence.open)drawHistory(log,history)
  }catch(e){if(read===historyRead&&!(e instanceof Stale))log.textContent=words(e)}
 }
 evidence.id='history-'+p.ID
 place(evidence)
 // offer adds a button that acts on exactly this revision, with a field for the
 // reason if one is needed.
 const offer=(label:string,path:string,done:(state:string)=>string,reason?:[string,string])=>{
  const {field,wrap}=reason?textField(reason[0],reason[1]+'/'+p.ID):{field:undefined,wrap:undefined}
  if(wrap)panel.append(wrap)
  panel.append(' ',button(label,title,b=>{
   if(field&&!field.reportValidity())return
   return act(b,async()=>{
    const result=await api(path,JSON.stringify({ID:p.ID,Revision,...(field?{Reason:field.value}:{})}))
    if(field)drafts.delete(field.dataset.draft!)
    return done(result?.State)
   })
  }))
 }
 const moved=(state:string)=>p.Claim.Name+' · '+state,may=(role:string,...states:string[])=>actionRole===role&&states.includes(state)
 if(may('requester','verified')&&samePerson(person.ID,p.Requester))offer('Request retirement','retire',moved,['Retirement reason','retire'])
 if(may('approver','retire-proposed'))offer('Approve retirement','review',moved)
 if(may('operator','retire-approved','withdrawing-A','withdrawing-PTR','unreserving','persisting-retirement','removed'))offer('Withdraw approved values','withdraw',moved)
 let hold:Promise<unknown>|undefined
 if(state==='on-hold'){
  const times=document.createElement('div')
  panel.append(times)
  hold=events().then(history=>{
   const check=history.filter(e=>e.Kind==='hold').at(-1)
   if(!check?.Body)return
   const h=check.Body
   const when=document.createElement('p')
   when.textContent=check.Occurred?'Release checked '+check.Occurred:'Release check time unknown'
   times.append(when)
   const stamp=(epoch:number)=>epoch?new Date(epoch*1000).toISOString():'not recorded'
   const summary=document.createElement('p')
   summary.textContent='Lease expiry '+stamp(h.LeaseUntil)+' · Cache deadline '+stamp(h.CacheUntil)+' · Earliest release '+stamp(h.HoldUntil)
   const why=[...(h.Reasons??[]),...(h.Notes??[])]
   times.append(summary,...(why.length?[lines(why)]:[]),releaseDNS(check,history[history.indexOf(check)+1],p))
  }).catch(e=>{if(!(e instanceof Stale))times.textContent='The times of the hold cannot be read. '+words(e)})
  if(actionRole==='operator')offer('Check and release if safe','release',next=>{
   if(next==='retired')return moved(next)+'. Address released. Reuse requires a new request.'
   if(next==='on-hold')return moved(next)+'. Address still held. Review the deadlines and remaining checks.'
   return moved(next)
  })
 }
 const planned=windows?.Schedules.find(s=>s.ID===p.ID&&s.Revision===Revision&&openSchedule(s))
 if(planned&&['operator','approver'].includes(actionRole??''))offer('Cancel schedule','unschedule',()=>'Schedule cancelled.',['Reason to cancel the schedule','unschedule'])
 // Giving up a claim writes nothing, so it also works at a site that is only read.
 if(['proposed','approved'].includes(state)&&(person.Role==='approver'||person.Role==='requester'&&samePerson(person.ID,p.Requester))){
  const no=person.Role==='approver'
  // After the approval there is nothing left to reject.
  const reject=no&&state==='proposed'
  offer(reject?'Reject this request':no?'Cancel this approved request':'Cancel this request','cancel',()=>p.Claim.Name+' · cancelled. The address is free again.',[reject?'Reason to reject':'Reason to cancel the request','cancel'])
 }
 if(!['proposed','approved',...closedStates].includes(state)){
  const result=document.createElement('p')
  result.setAttribute('role','status')
  panel.append(' ',button('Compare with live systems',title,b=>once(b,async()=>{
   result.textContent='Checking.'
   try{
    const c=await api('device?id='+encodeURIComponent(p.ID)) as {Complete:boolean,Expected:boolean,Checked:string,Drift:string[],Elsewhere:{Location:string,Server:string,Type:string,Status:string,Values:string[],Observed:string,Recent:boolean,Agrees:boolean}[]}
    result.textContent=c.Checked+'\n'+(!c.Complete?'A source did not answer. This check proves nothing.':state==='on-hold'?'This comparison does not release the address. Review the recorded DNS answers and deadlines before using Check and release if safe.':!c.Expected?'This change is in progress, so there is no finished state to compare. Use Check live state and retry to continue it.':c.Drift.length?'Differences: '+c.Drift.join('. ')+'.':'The reservation, both records and all answers match.')+c.Elsewhere.map(x=>'\n'+x.Location+' saw '+(x.Values.join(', ')||x.Status)+' for '+x.Type+' at '+x.Server+', '+x.Observed+(x.Recent?'':' (old)')+(x.Agrees?'':'. This differs.')).join('')
   }catch(e){if(!(e instanceof Stale))result.textContent=words(e)}
  })),result)
 }
 if(may('operator','approved','retire-approved')&&!planned){
  const start=textField('Start (UTC)','start/'+p.ID),until=textField('Latest finish (UTC)','until/'+p.ID),after=textField('Only after these changes (IDs, optional)','after/'+p.ID)
  after.field.required=false
  panel.append(start.wrap,until.wrap,after.wrap,button('Schedule this change',title,b=>{
   if(!start.field.reportValidity()||!until.field.reportValidity())return
   return act(b,async()=>{
    await api('schedule',JSON.stringify({ID:p.ID,Revision,Start:utc(start.field.value),Until:utc(until.field.value),After:after.field.value.split(/[\s,]+/).filter(Boolean)}))
    for(const x of ['after/','start/','until/'])drafts.delete(x+p.ID)
    return 'Scheduled. It runs inside this window or not at all.'
   })
  }))
 }
 if(may('operator','approved','reserving','persisting','publishing-A','publishing-PTR'))offer(state==='approved'?'Apply approved change':'Check live state and retry','apply',()=>'Published. Waiting for acquisition, renewal and DNS observations.')
 if(may('approver','proposed'))offer('Approve this revision','approve',()=>'Approved. Provider execution is a separate step.')
 await hold
}

type InventoryEntry=Assignment & {Kind:string,Detail:string,Matched:boolean,ChangeID?:string}
type Matches={Current:boolean,Checked:string,Sources:Source[],Matches:number,Entries:InventoryEntry[]}
let searchResults:Matches|undefined
let searchSequence=0
function clearResults(){
 searchSequence++
 pageSizes.delete('results')
 el('results').replaceChildren()
 searchResults=undefined
 put('lookup-status','Search the last saved observations and device changes for this site.')
}
function resetSearch(){
 input('term').value=''
 clearResults()
}
function updateSearchStatus(){
 if(!searchResults)return
 const {Current,Checked,Sources,Matches,Entries}=searchResults
 const recent=Current&&(Sources??[]).every(fresh)
 const counts=Matches?Matches+' direct · '+(Entries.length-Matches)+' related.':'No match in the saved inventory.'
 const warning=recent?'Provider data was current when checked.':'Provider data is missing or expired. Save fresh observations.'
 put('lookup-status',counts+' Checked '+new Date(Checked).toISOString().slice(0,19)+'Z. '+warning+' A match or absence cannot prove availability.')
}
el('disconnect').onclick=()=>{
 void fetch('/v1/logout',{method:'POST',headers:{Authorization:'Bearer '+token},body:'{}',keepalive:true}).catch(()=>{})
 token=''
 resetSite()
 clearEstate()
 window.location.replace('/')
}
el('lookup-form').onsubmit=async event=>{
 event.preventDefault()
 const term=input('term').value.trim()
 clearResults()
 const sequence=searchSequence
 if(!term){el('lookup-status').textContent='Enter a search term.';return}
 el('lookup-status').textContent='Searching saved observations…'
 try{
  const result=await api('search?q='+encodeURIComponent(term)) as Matches
  if(sequence!==searchSequence)return
  searchResults=result
  updateSearchStatus()
  if(!result.Entries.length)return
  pages('results',['Relationship','Source','Address and name','Owner and device','Observation or next action'],result.Entries,
   e=>[e.Matched?'Direct':'Related',e.Kind,[e.Address,e.Name].filter(Boolean).join('\n'),[e.Owner,e.Device,e.Tags].filter(Boolean).join('\n'),e.Detail],()=>{},(row,e)=>{
    if(!e.ChangeID)return
    const link=document.createElement('a')
    link.href='#change-'+e.ChangeID
    link.textContent='Review change '+e.ChangeID
    link.onclick=event=>{
     event.preventDefault()
     if(!openChange(e.ChangeID!))el('lookup-status').textContent='This change arrived after the page loaded. Reload inventory to inspect it.'
    }
    row.cells[4].append(document.createElement('br'),link)
   })
 }catch(error){if(sequence===searchSequence)fail(error,'lookup-status')}
}

type Lease6={Resource:string,Type:string,Start:number,End:number,State:number}
type Report6={
 Scope:{Subnet:string,Delegation:string,DelegatedBits:number},Source:Source,Leases:Lease6[]|null,
 Delegations?:{Total:string,Active:number,Other:number}
}
let v6:Report6|undefined
let v6Sequence=0
function resetV6(){
 v6Sequence++
 v6=undefined
 input('term6').value=''
 for(const id of ['scope6','coverage6','leases6'])el(id).replaceChildren()
}
function updateV6Status(){
 if(!v6)return
 const {Source:s,Scope:scope,Delegations:use}=v6
 const coverage=fresh(s)&&use
 const stamp=coverage?'Observed '+s.Observed+' until '+s.Expires:s.Problem||'Expired. Check DHCPv6 again.'
 put('scope6',[scope.Subnet,scope.Delegation,s.Location,stamp].join(' · '))
 put('coverage6',coverage?
  'Entire pool at observation · '+coverage.Active+' active /'+scope.DelegatedBits+' delegations out of '+coverage.Total+' · '+coverage.Other+' other lease records. A matching prefix does not identify an individual host.':
  'Current usage unavailable. Never infer availability from a missing or expired observation.')
}
async function loadV6(){
 const term=input('term6').value.trim()
 const sequence=++v6Sequence
 v6=undefined
 el('coverage6').replaceChildren()
 el('leases6').replaceChildren()
 el('scope6').textContent='Reading DHCPv6 leases…'
 try{
  const result:Report6=await api('dhcp6'+(term?'?q='+encodeURIComponent(term):''))
  if(sequence!==v6Sequence)return
  v6=result
  updateV6Status()
  if(!result.Leases)return
  if(!result.Leases.length){
   el('leases6').textContent='No matching lease observed. This cannot prove availability.'
   return
  }
  const date=(epoch:number)=>new Date(epoch*1000).toISOString()
  pages('leases6',['Resource','Type','Lease start','Valid until','Kea state'],result.Leases,l=>[l.Resource,l.Type,date(l.Start),date(l.End),String(l.State)])
 }catch(error){if(sequence===v6Sequence)fail(error,'scope6')}
}
el('lookup6').onsubmit=e=>{e.preventDefault();void loadV6()}

type CapacityReport={
 Mode:'worksheet'|'site'|'delegated', Sources:Source[], Block:string, Bits:number,
 Total:string, Blocked:string, Gaps:string, FirstGap:string, Split:string[], Merge:string,
 Moves:{From:string,To:string,Conflict:boolean}[], Notes:string[]
}
const capacityForm=el('capacity') as HTMLFormElement
let capacity:CapacityReport|undefined
let capacityVersion=0
function clearCapacity(){
 capacityVersion++
 capacity=undefined
 for(const id of ['space-status','space-counts','space-split','space-moves','space-notes'])el(id).replaceChildren()
}
function resetCapacity(){
 clearCapacity()
 capacityForm.reset()
 ;(el('planning') as HTMLDetailsElement).open=false
 el('live-presets').hidden=true
}
function updateCapacityStatus(){
 if(!capacity)return
 const text=el('space-status')
 if(capacity.Mode==='worksheet'){
  put('space-status','Worksheet only. No site data was read.')
  return
 }
 if(!capacity.Sources.length||!capacity.Sources.every(fresh)){
  clearCapacity()
  text.textContent='Source data expired. Calculate again for a current estimate.'
  return
 }
 const earliest=Math.min(...capacity.Sources.map(s=>Date.parse(s.Expires)))
 put('space-status','Live estimate for '+capacity.Block+'. Recheck by '+new Date(earliest).toISOString()+'.')
}
function presetCapacity(block:string,bits:number){
 clearCapacity()
 ;(capacityForm.elements.namedItem('Block') as HTMLInputElement).value=block
 const length=capacityForm.elements.namedItem('Bits') as HTMLInputElement
 length.value=String(bits)
 length.focus()
}
el('site-capacity').onclick=()=>presetCapacity('site',32)
el('pd-capacity').onclick=()=>{
 if(!v6){clearCapacity();el('space-status').textContent='Check DHCPv6 coverage first.';return}
 presetCapacity('delegated',v6.Scope.DelegatedBits)
}
capacityForm.oninput=clearCapacity
capacityForm.onsubmit=async event=>{
 event.preventDefault()
 clearCapacity()
 const version=capacityVersion
 const fields=Object.fromEntries(new FormData(capacityForm))
 el('space-status').textContent='Calculating capacity…'
 try{
  const result=await api('capacity',JSON.stringify({...fields,Bits:Number(fields.Bits)})) as CapacityReport
  if(version!==capacityVersion)return
  capacity=result
  table('space-counts',['Block','Units','Blocked','Gaps','First gap'],[
   [result.Block+' in /'+result.Bits+' units',result.Total,result.Blocked,result.Gaps,result.FirstGap||'None']
  ])
  const split=result.Split.length?'Split into '+result.Split.join(' and ')+'.':'This is a single address.'
  const merge=result.Merge?' Common parent with destination '+result.Merge+'.':''
  el('space-split').textContent=split+merge
  if(result.Moves.length)table('space-moves',['Current range','Proposed range','Destination check'],
   result.Moves.map(m=>[m.From,m.To,m.Conflict?'Overlaps occupied or reserved space':'No overlap in supplied data']))
  for(const note of result.Notes){
   const item=document.createElement('li')
   item.textContent=note
   el('space-notes').append(item)
  }
  updateCapacityStatus()
 }catch(err){if(version===capacityVersion)fail(err,'space-status')}
}
