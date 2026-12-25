type Assignment = {Address:string, Name:string, Device:string, Owner:string, Tags?:string}
type Source = {System:string,Location:string, Observed:string, Expires:string, Problem:string}
type Answer = {TTL:number,NegativeTTL?:number,Server:string, Name:string, Type:string, Source:Source, Values:string[], Status:string}
type Lease = {Device:string, Address:string, End:number, State:number}
type Repair = {Name:string,Device:string,Keep:string,Address:string,Steps:{Provider:string,Target:string,Before:string,After:string}[]|null,Blocked?:string}
type Finding = {Address:string,Name:string,Source:string,Problem:string,Action:string}
type Replication = {Primary:string,Secondary:string,Source:Source,Answers:Answer[],Serials:{Zone:string,Primary:number|null,Secondary:number|null}[]}
type OptionSet = Record<string,string>
type PolicyClass = {Name:string,Options:OptionSet}
type KeaStatus={Member:string,Partner:string,Mode:string,Role:string,State:string,LastState:string,InTouch:boolean}
type KeaNetwork={DDNS?:boolean,HA?:KeaStatus,Leases:Lease[]|null,Relays?:string[],Options?:OptionSet,Classes?:PolicyClass[],Restricts?:string[]}
type InventoryReport = {Snapshot:{DNS?:string,DHCPServer?:string,ZoneUpdates?:boolean,Replication?:Replication,Scope:Record<string,string>,Plan:Assignment[],Sources:Source[],Network:KeaNetwork,Peer?:{Source:Source,Network:KeaNetwork},Answers:Answer[]},Findings:Finding[],Repairs:Repair[]}
const el = (id:string)=>document.getElementById(id)!
const input = (id:string)=>el(id) as HTMLInputElement
let token = ''
let site=''
type SiteEntry={ID:string,Tenant:string,Site:string,Domain:string,View:string,Prefix:string,Zone:string,User:string,Role:string}
let session=0
let current:InventoryReport|undefined
const message = (s:string)=>el('message').textContent=s
async function api(path:string,body?:BodyInit):Promise<any>{
 const started=session
 const res=await fetch('/v1/'+path,{method:body?'POST':'GET',headers:{Authorization:'Bearer '+token,...(site?{'Zonectl-Site':site}:{})},body})
 const data=await res.json()
 if(started!==session)throw Error("The previous session closed.")
 if(!res.ok)throw Error(String(data))
 return data
}
function table(id:string,headers:string[],rows:string[][]){
 const t=document.createElement('table')
 const h=t.createTHead().insertRow()
 for(const v of headers){const th=document.createElement('th');th.scope='col';th.textContent=v;h.append(th)}
 const b=t.createTBody()
 for(const row of rows){const r=b.insertRow();for(const v of row)r.insertCell().textContent=v}
 el(id).replaceChildren(t)
}
const fresh=(x:Source)=>!x.Problem&&Date.parse(x.Observed)<=Date.now()&&Date.parse(x.Expires)>Date.now()
type ViewResult={Name:string,Owner:string,Expected:string,Authority:Answer,Resolver:Answer,Explanation:string,RecheckAfter?:string}
let views:ViewResult[]=[]
function drawViews(){
 const answer=(a:Answer)=>a.Source.Problem||((a.Values?.join(', ')||(a.Status==='NOERROR'?'No data':a.Status))+' · '+(a.NegativeTTL??a.TTL)+' s')
 table('viewResults',['View and name','Expected','Authoritative','Recursive','Next action'], views.map(v=>[
  v.Name+'\n'+v.Owner,v.Expected,answer(v.Authority),answer(v.Resolver),
  !fresh(v.Authority.Source)||!fresh(v.Resolver.Source)?'Repeat the check. An observation is missing or expired.':v.Explanation+(v.RecheckAfter?'\nRecheck after '+v.RecheckAfter:'')
 ]))
}
function render(){
 if(!current)return
 if(views.length)drawViews()
 const {Snapshot:s,Findings:issues}=current
 const site=s.Scope,dhcp=s.DHCPServer??'Kea'
 el('scope').textContent=[site.Tenant,site.Site,site.View,site.Prefix].join(' / ')
 el('raw').textContent=JSON.stringify(s,null,2)
 el('sources').replaceChildren(...(s.Sources??[]).map(x=>{
  const node=document.createElement('span')
  node.textContent=x.System+' · '+(x.Problem|| (fresh(x)?'Observed':'Expired'))
  if(!fresh(x))node.className='bad'
  return node
 }))
 el('dynamic').hidden=!s.Network.DDNS
 if(s.Network.DDNS){
  const active=s.Sources.some(x=>x.System===dhcp+' subnet'&&fresh(x))
  el('dynamic-status').textContent=active?dhcp+' has dynamic DNS enabled. Static device changes are blocked.':'The last check found dynamic DNS enabled. Refresh the subnet before acting.'
 }
 const pair=s.Peer
 el('kea-pair').hidden=!pair&&!s.Network.HA
 if(pair||s.Network.HA){
  const issue=issues.find(x=>x.Source==='Kea peer')
  const live=pair&&fresh(pair.Source)&&['Kea subnet','Kea leases'].every(name=>s.Sources.some(x=>x.System===name&&fresh(x)))
  el('pair-status').textContent=!live?'Refresh both peers. Observations are incomplete or expired.':
   issue?.Problem??'The observed lease sets and supported settings agree.'
  const row=(n?:KeaNetwork)=>{
   const ha=n?.HA
   return [ha?.Member??'Unknown',ha?.Role??'Unknown',ha?.State??'Unavailable',ha?.InTouch?ha.LastState:'No current contact',String(n?.Leases?.length??'Unavailable')]
  }
  table('pair-members',['Member','Role','Local state','Last partner state','Lease records'],[row(s.Network),row(pair?.Network)])
 }
 const {Relays=[],Options={},Classes=[]}=s.Network
 const hasPolicy=Relays.length>0||Classes.length>0
 el('dhcp-path').hidden=!hasPolicy
 if(hasPolicy){
  const src=s.Sources.find(x=>x.System===dhcp+' subnet')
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
  table('serials',['Zone','Primary '+secondary.Primary,'Secondary '+secondary.Secondary],secondary.Serials.map(v=>[v.Zone,String(v.Primary??'Unavailable'),String(v.Secondary??'Unavailable')]))
 }
 updateSearchStatus()
 updateCapacityStatus()
 updateV6Status()
 const query=input('search').value.toLowerCase()
 const plan=(s.Plan??[]).filter(a=>Object.values(a).join(' ').toLowerCase().includes(query))
 table('assignments',['CSV assignment','Owner and device',dhcp+' lease','Forward lookup','Reverse lookup'],plan.map(a=>{
  const leases=(s.Network.Leases??[]).filter(l=>l.Device===a.Device||l.Address===a.Address)
  const answers=(typ:string)=>{
   const name=typ==='PTR'?reverseName(a.Address):a.Name
   return [...(s.Answers??[]),...(secondary?.Answers??[])]
    .filter(r=>r.Type===typ&&r.Name===name)
    .map(r=>{
     const value=r.Values?.join(', ')||r.Status||'Unavailable'
     if(!fresh(r.Source))return r.Server+'\nUnconfirmed · '+value
     const ttl=r.NegativeTTL===undefined?'TTL '+r.TTL:'Negative TTL '+r.NegativeTTL
     return r.Server+'\n'+value+' · '+ttl+'s at lookup'
    }).join('\n')
  }
  const leaseState=(l:Lease)=>l.State===1?'Declined':l.State===2?(s.DHCPServer?'Expired':'Reclaimed'):l.State?'State '+l.State:l.End*1000>Date.now()?'Active':'Expired'
  return [a.Name+'\n'+a.Address,a.Owner+'\n'+a.Device+(a.Tags?'\n'+a.Tags:''),leases.map(l=>l.Address+' · '+l.Device+'\n'+leaseState(l)).join('\n')||'No lease observed',answers(a.Address.includes(':')?'AAAA':'A'),answers('PTR')]
 }))
 table('repairs',['Device','To keep','Service and target','Now','Proposed'],current.Repairs.flatMap(r=>{
  const who=r.Name+'\n'+r.Device,side=(r.Keep==='plan'?'the plan, ':'what the device uses, ')+r.Address
  return r.Blocked?[[who,side,'Not possible','',r.Blocked+'.']]:(r.Steps??[]).map(x=>[who,side,x.Provider+'\n'+x.Target,x.Before,x.After])
 }))
 el('repair-panel').hidden=!current.Repairs.length
 table('findings',['Name or IP','Source','Observation','Next action'],issues.map(x=>[x.Name||x.Address,x.Source,x.Problem,x.Action]))
}
function reverseName(address:string){
 if(!address.includes(':'))return address.split('.').reverse().join('.')+'.in-addr.arpa.'
 const [head,tail]=address.split('::')
 const left=head?head.split(':'):[],right=tail?tail.split(':'):[]
 const groups=[...left,...Array(address.includes('::')?8-left.length-right.length:0).fill('0'),...right]
 return [...groups.map(g=>g.padStart(4,'0')).join('')].reverse().join('.')+'.ip6.arpa.'
}
async function loadInventoryReport(path='inventory',body?:BodyInit){
 resetSearch()
 try{
  message('Loading observations…')
  current=await api(path,body) as InventoryReport
  el('workspace').hidden=false
  render()
  await changes()
  // An expired observation is a finding too, so the number grows with time.
  const old=current.Findings.filter(f=>f.Problem.includes('expired')).length
  message((path==='refresh'||path==='plan'?'Observations saved. ':'')+(current.Snapshot.Plan?.length?current.Findings.length+' findings at last check.'+(old?' '+old+' of them only say that an observation has expired. Compare the plan again for current ones.':''):'No plan yet. Preview a CSV file to compare it with the connected services.'))
  el('mode').textContent=path==='preview'?'Preview only. No changes saved.':'Read-only comparison. Missing observations do not establish availability.'
 }catch(e){message(String(e))}
}
// Show who is signed in instead of an empty token field.
function signedIn(text:string){
 el('signed-in').textContent=text
 el('signed-in').hidden=!text
 el('sign-in').hidden=!!text
 el('logins').hidden=!!text
 el('disconnect').hidden=!text
}
function resetSite(){
 session++
 tickets=[]
 drafts.clear()
 freezes=[]
 resetMove()
 resetCapacity()
 resetSearch()
 resetPlan()
 resetV6()
 resetNetworks()
 resetRecords()
 resetSigning()
 input('search').value=''
 input('csv').value=''
 input('report').value=''
 ;(el('request') as HTMLFormElement).reset()
 requestID=crypto.randomUUID()
 views=[]
 el('proposals').replaceChildren()
 el('mode').replaceChildren()
 el('scope').textContent='Local workspace'
 current=undefined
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
function clearEstate(){
 clearFind()
 input('find').value=''
 el('estate').hidden=true
 el('estate-status').textContent=''
 for(const id of ['estate-sites','estate-work'])el(id).replaceChildren()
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
  const button=document.createElement('button')
  button.type='button'
  button.textContent='Open '+s.Site
  button.onclick=()=>openSite(s.ID)
  cells[i].cells[cells[i].cells.length-1].append(button)
 })
}
async function drawEstate(){
 const list=await api('overview') as Summary[]
 // One site needs no list to choose from, but its open work matters as much.
 const one=list.length<2
 el('estate-title').textContent=one?'Overview':'All sites'
 el('estate-about').textContent=one?'Open work at this site, from saved data.':'Saved data from every site you can use. Nothing here contacts a DNS or DHCP server.'
 el('find-form').hidden=one
 el('estate-work').replaceChildren()
 const age=(s:Summary)=>s.Problem||(s.Saved?s.Saved+(s.Current?'\nCurrent':'\nExpired'):'Never saved')
 table('estate-sites',['Site','Your role','Last saved','Devices','Findings','Next step','Open'],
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
 }catch(error){if(sequence===findSequence)el('find-status').textContent=String(error)}
}
// One token can serve several sites. Each choice clears the previous site's data.
async function loadSites(){
 site=''
 clearEstate()
 el('site-choice').hidden=true
 const choice=el('site') as HTMLSelectElement
 choice.replaceChildren()
 try{
  const list=await api('sites').catch(e=>{signedIn('');throw e}) as SiteEntry[]
  const many=new Set(list.map(s=>s.Tenant)).size>1
  for(const s of list){
   const option=document.createElement('option')
   option.value=s.ID
   option.textContent=[...(many?[s.Tenant]:[]),s.Site,s.Prefix,s.View,s.Role].join(' · ')
   choice.append(option)
  }
  el('site-choice').hidden=list.length<2
  if(list.length>1)site=list[0].ID
  await drawEstate()
  await loadInventoryReport()
 }catch(e){message(String(e))}
}
el('site').onchange=()=>{
 resetSite()
 site=(el('site') as HTMLSelectElement).value
 void loadInventoryReport()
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
 if(mark==='#login-failed'){message('The sign-in did not work. Try again, or ask your administrator.');return}
 if(mark==='#login-unavailable'){message('The sign-in service cannot be reached.');return}
 if(mark==='#login-unknown'){message('There is no sign-in with this name. Ask your administrator how it is spelled.');return}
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
  resetSite()
  token=s.Token
  void loadSites()
 }catch(e){signedIn('');message((e as Error).message)}
}
async function offerLogins(){
 const names=await api('logins').catch(()=>[]) as string[]
 el('logins').replaceChildren(...names.map(name=>{
  const b=document.createElement('button')
  b.type='button'
  b.textContent='Sign in with '+name
  b.onclick=()=>void startLogin(name)
  if(name)return b
  // Several organizations use this server, and it names none of them.
  const both=document.createElement('span'),label=document.createElement('label'),field=document.createElement('input')
  label.append('Name of your sign-in ',field)
  b.textContent='Sign in'
  b.onclick=()=>{const own=field.value.trim();if(own)void startLogin(own)}
  field.onkeydown=e=>{if(e.key==='Enter'){e.preventDefault();b.click()}}
  both.append(label,' ',b)
  return both
 }))
}
void offerLogins()
void finishLogin()
el('login').onsubmit=e=>{
 e.preventDefault()
 resetSite()
 signedIn('Signing in')
 token=input('token').value
 input('token').value=''
 void loadSites()
}
el('import').onsubmit=e=>{
 e.preventDefault()
 const file=input('csv').files?.[0]
 if(file)void loadInventoryReport((e.submitter as HTMLButtonElement).value,file)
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
el('netbox-read').onclick=async()=>{
 resetPlan()
 el('netbox-status').textContent='Reading the plan.'
 try{
  const {Plan:p,Saved,Changes}=await api('plan') as PlanReport
  planRevision=p.Revision
  el('netbox-status').textContent=p.Source.System+' '+p.Version+', '+p.Routing+'. '+p.Rows.length+' devices, '+p.Occupied.length+' held, '+Changes.length+' differences. '+(Saved===p.Revision?'This is the saved plan.':'Review it, then save.')
  table('netbox-changes',['Address','Difference','Saved here','In the plan'],Changes.map(c=>[c.Address,c.Kind,c.Saved||'None',c.Current||'None']))
  table('netbox-held',['Addresses','Record','Name and device','Reason'],p.Occupied.map(o=>[o.First===o.Last?o.First:o.First+' - '+o.Last,o.Object,[o.Name,o.Device].filter(Boolean).join('\n')||'None',o.Reason]))
  table('netbox-rows',['Address','Name and device','Owner','Record','Not imported'],p.Rows.map(r=>[r.Address,r.Name+'\n'+r.Device,r.Owner,(r.Ref||'ip-address/'+r.ID)+' '+r.Node+' '+r.Interface,r.Unmapped.join(', ')||'Nothing']))
  el('netbox-notes').replaceChildren(...p.Notes.map(note=>{const li=document.createElement('li');li.textContent=note;return li}))
  el('netbox-detail').hidden=false
  el('netbox-save').hidden=p.Rows.length===0
 }catch(e){resetPlan();el('netbox-status').textContent=e instanceof Error?e.message:String(e)}
}
el('netbox-save').onclick=async()=>{
 const Revision=planRevision
 resetPlan()
 await loadInventoryReport('plan',JSON.stringify({Revision}))
}
el('reload').onclick=()=>void loadInventoryReport()
input('search').oninput=render
async function download(path:string){
 try{
 const blob=new Blob([JSON.stringify(await api(path),null,2)],{type:'application/json'})
 const a=document.createElement('a')
 a.href=URL.createObjectURL(blob)
 a.download='zonectl-'+path+'.json'
 a.click()
 URL.revokeObjectURL(a.href)
 }catch(e){message(String(e))}
}
el('history').onclick=()=>void download('history')
el('export').onclick=()=>void download('export')
el('observer').onsubmit=async e=>{
 e.preventDefault()
 const file=input('report').files?.[0]
 if(!file)return
 try{
  await api('observe',file)
  await changes()
  message('Verified the client, lease and DNS observations.')
 }catch(err){message(String(err))}
}
setInterval(render,5000)
type HistoryEvent={Kind:string,Actor:string,Occurred:string,Body:Record<string,any>}
const kinds:Record<string,string>={proposed:'Requested',approved:'Approved',reserving:'Started the reservation',persisting:'Reservation confirmed, saving it permanently',readback:'Read both services again',dispatch:'Sent to the service',accepted:'The service accepted it',
 uncertain:'The service gave no clear answer',conflict:'Stopped by a difference','publishing-A':'Started the forward record','publishing-PTR':'Started the reverse record','awaiting-observation':'Published, waiting for a client check',verified:'Verified with a real client',observation:'Client report checked',
 'retire-proposed':'Retirement requested','retire-approved':'Retirement approved','withdrawing-A':'Started removing the forward record','withdrawing-PTR':'Started removing the reverse record',unreserving:'Started removing the reservation','persisting-retirement':'Reservation removed, saving that permanently',
 removed:'Removed from both services','on-hold':'Address on hold',hold:'Checked for safe release',retired:'Released',superseded:'Ended, because it no longer exists at the services',superseding:'Reason it ended','restore-accepted':'Restored database accepted',cancelled:'Cancelled',cancellation:'Reason for the cancellation',scheduled:'Scheduled',unscheduled:'Schedule cancelled','schedule-run':'Schedule started an attempt','schedule-result':'Schedule result'}
const actions:Record<string,string>={'config-set':'reservation','config-write':'permanent reservation',A:'forward record',PTR:'reverse record','remove-A':'removal of the forward record','remove-PTR':'removal of the reverse record','remove-reservation':'removal of the reservation','persist-removal':'permanent removal'}
function drawHistory(place:HTMLElement,events:HistoryEvent[]){
 const t=document.createElement('table')
 const head=t.createTHead().insertRow()
 for(const v of ['Time','Who','What','Details']){const th=document.createElement('th');th.scope='col';th.textContent=v;head.append(th)}
 const body=t.createTBody()
 for(const e of events){
  const b=e.Body??{},r=body.insertRow()
  const detail=[b.Action?actions[b.Action]??b.Action:'',b.Reason??'',b.Result??'',...(Array.isArray(b.Reasons)?b.Reasons:[]),...(Array.isArray(b.Notes)?b.Notes:[])].filter(Boolean).join('. ')
  for(const v of [e.Occurred,e.Actor,kinds[e.Kind]??e.Kind,detail])r.insertCell().textContent=v
 }
 const raw=document.createElement('details'),title=document.createElement('summary'),pre=document.createElement('pre')
 title.textContent='Raw history'
 pre.textContent=JSON.stringify(events,null,2)
 raw.append(title,pre)
 place.replaceChildren(t,raw)
}
type Work = {
 State:string, Revision:string,
 Plan:{ID:string,Requester:string,Reason:string,RetireOn:string,Claim:Assignment,
 Steps:{Provider:string,Target:string,Before:string,After:string,Recovery:string}[]}
}
let requestID=crypto.randomUUID()
el('request').onsubmit=async e=>{
 e.preventDefault()
 try{
  const form=el('request') as HTMLFormElement
  const data=Object.fromEntries(new FormData(form))
  await api('request',JSON.stringify({ID:requestID,Request:data}))
  requestID=crypto.randomUUID()
  form.reset()
  await changes()
  message('Claim held. A second operator must approve the displayed revision.')
 }catch(err){message(String(err))}
}
type BulkReport={Batch:string,Revision:string,Rows:{ID:string,Name:string,Device:string,Address:string,State:string,Problem:string}[],Counts:Record<string,number>,Next:string}
let bulk={batch:'',rows:''}
const bulkCall=(Action:string,Batch:string,Rows='',Revision='')=>api('bulk',JSON.stringify({Action,Batch,Rows,Revision})) as Promise<BulkReport>
function drawBulk(b:BulkReport){
 table('bulk-rows',['Device',el('identifier').textContent!,'Address','State'],b.Rows.map(r=>[r.Name,r.Device,r.Address||'None',r.Problem||r.State||'Free now']))
}
el('bulk-form').onsubmit=async e=>{
 e.preventDefault()
 const file=input('bulk-csv').files?.[0]
 if(!file)return
 el('bulk-submit').hidden=true
 try{
  bulk={batch:'batch-'+crypto.randomUUID().slice(0,8),rows:await file.text()}
  const b=await bulkCall('preview',bulk.batch,bulk.rows)
  drawBulk(b)
  el('bulk-submit').hidden=b.Rows.some(r=>r.Problem)
  message(b.Next)
 }catch(err){message((err as Error).message)}
}
el('bulk-submit').onclick=async()=>{
 el('bulk-submit').hidden=true
 try{
  const b=await bulkCall('submit',bulk.batch,bulk.rows)
  drawBulk(b)
  await changes()
  message(b.Rows.length+' devices requested as '+b.Batch+'. '+b.Next)
 }catch(err){message((err as Error).message)}
}
// Changes that share a name and end in a number were requested together.
function drawBatches(list:Work[],role:string|undefined){
 const groups=new Map<string,Work[]>()
 for(const w of list){
  const name=/^(batch-.+)-\d{3}$/.exec(w.Plan.ID)?.[1]
  if(name)groups.set(name,[...(groups.get(name)??[]),w])
 }
 const open=[...groups].filter(([,g])=>g.some(w=>!['verified','retired','cancelled','superseded'].includes(w.State)))
 el('batches').replaceChildren()
 if(!open.length)return
 table('batches',['Batch','Devices','States','Action'],open.map(([name,g])=>[name,String(g.length),[...new Set(g.map(w=>w.State))].join(', '),'']))
 const rows=el('batches').querySelectorAll<HTMLTableRowElement>('tbody tr')
 open.forEach(([name,g],i)=>{
  const action=role==='approver'&&g.some(w=>w.State==='proposed')?'approve':role==='operator'&&g.some(w=>['approved','reserving','persisting','publishing-A','publishing-PTR'].includes(w.State))?'apply':''
  if(!action)return
  const button=document.createElement('button')
  button.type='button'
  button.textContent=(action==='approve'?'Approve all of ':'Apply all of ')+name
  button.onclick=async()=>{
   button.disabled=true
   try{
    const now=await bulkCall('read',name)
    // The person decides on what this page shows, not on something newer.
    if(now.Rows.length!==g.length||now.Rows.some(r=>!g.some(w=>w.Plan.ID===r.ID&&w.State===r.State&&w.Plan.Claim.Address===r.Address)))throw Error('This batch changed. Reload it and look again.')
    const b=await bulkCall(action,name,'',now.Revision)
    await changes()
    const bad=b.Rows.filter(r=>r.Problem)
    message(b.Next+(bad.length?' '+bad.map(r=>r.Name+' '+r.Problem).join(' '):''))
   }catch(err){message((err as Error).message);button.disabled=false}
  }
  rows[i].cells[3].append(button)
 })
}
type Prepared={Name:string,Owner:string,Reason:string,Days:number}
function offerTemplates(list:Prepared[]){
 const choice=el('template') as HTMLSelectElement
 el('template-choice').hidden=!list.length
 choice.replaceChildren(...['',...list.map(t=>t.Name)].map(name=>{const o=document.createElement('option');o.value=name;o.textContent=name||'None';return o}))
 choice.onchange=()=>{
  const t=list.find(x=>x.Name===choice.value)
  if(!t)return
  const form=(el('request') as HTMLFormElement).elements
  const set=(name:string,value:string)=>(form.namedItem(name) as HTMLInputElement).value=value
  set('Owner',t.Owner)
  set('Reason',t.Reason)
  set('RetireOn',new Date(Date.now()+t.Days*864e5).toISOString().slice(0,10))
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
el('restore-read').onclick=async()=>{
 try{message('Comparing with the live services…');drawRestore(await api('restore') as RestoreReport);message('Compared.')}
 catch(err){el('restore-form').hidden=true;message(String(err))}
}
el('restore-form').onsubmit=async e=>{
 e.preventDefault()
 const form=el('restore-form') as HTMLFormElement
 try{
  const done=await api('restore',JSON.stringify({Revision:restoreSeen,Reason:String(new FormData(form).get('Reason'))})) as RestoreReport
  form.reset()
  await changes()
  drawRestore(done,true)
  message('Restored database accepted.')
 }catch(err){message(String(err))}
}
let moveUser={ID:'',Role:''}
function resetMove(){
 for(const id of ['move-sides','move-next'])el(id).textContent=''
 for(const id of ['move-counts','move-rows'])el(id).replaceChildren()
 el('move-form').hidden=true
}
function drawMove(m:MoveReport){
 el('move-sides').textContent='From '+m.From+' to '+m.To+'. Compared '+m.Checked+'.'
 el('move-next').textContent=(m.Ready?'Ready. ':'')+m.Next+(m.Answers.length?' Different answers: '+m.Answers.join(', ')+'.':'')
 const words:Record<string,string>={same:'The same at both',missing:'To copy',different:'Different',review:'To review by hand',extra:'Only at the new provider',target:'Set by the new provider'}
 table('move-counts',['Record sets','Number'],Object.entries(words).filter(([k])=>m.Counts[k]).map(([k,v])=>[v,String(m.Counts[k])]))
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
 pages('move-rows',['Name and type','State','Current provider','New provider','Note'],rows.map(r=>[r.Name+'\n'+r.Type,words[r.State]??r.State,r.Values.length?r.Values.join('\n')+'\nTTL '+r.TTL:'None',r.Target?.length?r.Target.join('\n')+'\nTTL '+r.TargetTTL:'None',r.Note??'']),all=>{
  const unread=action==='approve'&&!all
  ;(el('move-act') as HTMLButtonElement).disabled=unread
  el('move-unread').hidden=!unread
 })
 el('move-act').hidden=!action
 el('move-act').textContent=label
 el('move-withdraw').hidden=!undo
 el('move-form').hidden=!action&&!undo
 const act=async(Action:string,Revision:string)=>{
  if(!input('move-reason').reportValidity())return
  message('Working at both providers.')
  try{drawMove(await api('move',JSON.stringify({Action,Revision,Reason:input('move-reason').value})) as MoveReport);input('move-reason').value='';message('Done. Read the next step.')}
  catch(e){message((e as Error).message)}
 }
 el('move-form').onsubmit=e=>{e.preventDefault();if(action)void act(action,revision)}
 el('move-withdraw').onclick=()=>void act('withdraw',m.Move!.Revision)
}
el('move-read').onclick=async()=>{
 resetMove()
 el('move-next').textContent='Reading both providers.'
 try{drawMove(await api('move') as MoveReport)}catch(e){el('move-next').textContent=(e as Error).message}
}
type Ticket={Change:string,Key:string,Link:string}
let tickets:Ticket[]=[]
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
type ZoneList={Checked:string,Total:number,Matches:number,Sets:{Name:string,Shown:string,Type:string,TTL:number,Values:string[],Keeper:string}[]}
const recordCall=(Action:string,x:{ID?:string,Of?:string,Rows?:string,Revision?:string,Reason?:string,Until?:string}={})=>api('records',JSON.stringify({Action,ID:'',Of:'',Rows:'',Revision:'',Reason:'',Until:'',...x})) as Promise<RecordChange>
let recordSheet='',recordID='',recordUntil='',recordSequence=0
const undoIDs=new Map<string,string>() // a repeated click asks for nothing new
const recentRecords=new Set<string>() // what this person just did stays in view
let policyZone=''
// A rule is about a name of others. Its place in the policy zone helps nobody.
const recordName=(s:{Name:string,Type:string})=>s.Type==='POLICY'&&policyZone&&s.Name.endsWith('.'+policyZone)?s.Name.slice(0,-policyZone.length-1):s.Name
function resetRecords(){
 recordSequence++
 recordSheet=''
 undoIDs.clear()
 recentRecords.clear()
 for(const id of ['records-next','records-status','records-list','records-requests','records-preview'])el(id).replaceChildren()
 for(const id of ['records-find','records-change','records-sheet','records-submit'])(el(id) as HTMLFormElement).reset()
 input('records-until').value=''
 el('records-submit').hidden=true
 el('records-panel').hidden=true
 ;(el('explain-form') as HTMLFormElement).reset()
 for(const id of ['explain-result','explain-steps'])el(id).replaceChildren()
}
type Explained={Name:string,Type:string,Result:string,Checked:string,Steps:{Part:string,Text:string}[]}
let explainSequence=0
el('explain-form').onsubmit=async e=>{
 e.preventDefault()
 const data=new FormData(el('explain-form') as HTMLFormElement),started=session,sequence=++explainSequence,q=new URLSearchParams()
 for(const k of ['name','type','from']){const v=String(data.get(k)??'').trim();if(v)q.set(k,v)}
 el('explain-steps').replaceChildren()
 el('explain-result').textContent='Asking the resolver and the zones.'
 try{
  const x=await api('explain?'+q) as Explained
  if(started!==session||sequence!==explainSequence)return
  el('explain-result').textContent=x.Name+' '+x.Type+'. '+x.Result
  table('explain-steps',['Part','What it does here'],x.Steps.map(s=>[s.Part,s.Text]))
 }catch(err){if(started===session&&sequence===explainSequence)el('explain-result').textContent=(err as Error).message}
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
 const refocus=keepFocus(),dest=el('records-requests')
 const opened=new Set([...dest.querySelectorAll<HTMLDetailsElement>('details[open]')].map(d=>d.id))
 dest.replaceChildren()
 const closed=(c:RecordChange)=>['verified','replaced','cancelled'].includes(c.State)&&!recentRecords.has(c.ID),old=r.Requests.filter(closed)
 const group=document.createElement('details'),name=document.createElement('summary')
 group.id='records-closed'
 group.open=opened.has(group.id)
 name.textContent=old.length===1?'One closed change':'The last '+old.length+' closed changes'
 group.append(name)
 for(const c of r.Requests){
  const panel=document.createElement('details'),title=document.createElement('summary'),about=document.createElement('p'),rows=document.createElement('div'),result=document.createElement('div')
  panel.id='record:'+c.ID // no ID contains a colon
  panel.open=opened.has(panel.id)||c.May.includes('approve')||c.May.includes('apply')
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
  const act=(label:string,Action:string,reason?:HTMLInputElement,into:HTMLElement=panel)=>{
   const b=document.createElement('button')
   b.type='button'
   b.textContent=label
   b.onclick=async()=>{
    if(reason&&!reason.reportValidity())return
    b.disabled=true
    try{
     const undo=Action==='undo',key=c.ID+' '+(reason?.value??'')
     if(undo&&!undoIDs.has(key))undoIDs.set(key,'rec-'+crypto.randomUUID().slice(0,13))
     const done=await recordCall(Action,undo?{ID:undoIDs.get(key),Of:c.ID,Reason:reason!.value}:{ID:c.ID,Revision:c.Revision,Reason:reason?.value??''})
     if(reason)drafts.delete(reason.dataset.draft!)
     recentRecords.add(done.ID)
     await drawRecordChanges(role)
     if(!el('estate').hidden)await drawEstate()
     if(done.Answers.length){
      const now=el('record-result:'+done.ID)
      if(now)table(now.id,['Server','Record','Answer'],done.Answers.map(a=>[a.Server,recordName(a)+'\n'+a.Type,a.Problem?'No usable answer: '+a.Problem:({new:'As approved',old:'Still the old answer',other:'Another answer',none:'No such record',unclear:'No such name. That can be the real answer by now'}[a.State]??a.State)+(a.Values.length?'\n'+a.Values.join('\n'):'')+(a.State!=='new'&&a.TTL?'\nIn caches for up to '+a.TTL+' s':'')]))
     }
     message(done.ID+' · '+done.State+'. '+done.Next)
    }catch(err){message((err as Error).message);await drawRecordChanges(role).catch(()=>{});b.disabled=false}
   }
   into.append(b)
  }
  if(c.May.includes('approve'))act('Approve these records','approve')
  if(c.May.includes('apply'))act(c.State==='approved'?'Publish these records':'Compare and continue','apply')
  if(c.May.includes('check'))act('Ask every server again','check')
  if(c.May.includes('cancel')){
   const {field,wrap}=textField('Reason to cancel '+c.ID,'record-cancel/'+c.ID)
   act(c.May.includes('approve')?'Reject '+c.ID:'Cancel '+c.ID,'cancel',field,line(panel,wrap))
  }
  if(c.May.includes('undo')&&r.Writes){
   const {field,wrap}=textField('Reason to take back '+c.ID,'record-undo/'+c.ID)
   act('Ask to take back '+c.ID,'undo',field,line(panel,wrap))
  }
 }
 refocus()
}
el('records-find').onsubmit=async e=>{
 e.preventDefault()
 const term=input('records-term').value.trim(),started=session
 el('records-list').replaceChildren()
 el('records-status').textContent='Reading both zones.'
 try{
  const z=await api('records'+(term?'?q='+encodeURIComponent(term):'')) as ZoneList
  if(started!==session)return
  el('records-status').textContent=z.Matches+' of '+z.Total+' record sets'+(term?' match '+term:'')+(z.Sets.length<z.Matches?', and the first '+z.Sets.length+' are shown':'')+'. Read '+z.Checked+'.'
  if(!z.Sets.length)return
  table('records-list',['Record','Lifetime','Values','Kept by','Change'],z.Sets.map(s=>[s.Shown+(s.Shown===s.Name||s.Type==='POLICY'?'':'\n'+s.Name),s.TTL+' s',s.Type+'\n'+s.Values.join('\n'),s.Keeper||'Record changes','']))
  if(el('records-panel').hidden)return
  const rows=el('records-list').querySelectorAll<HTMLTableRowElement>('tbody tr')
  z.Sets.forEach((s,i)=>{
   if(s.Keeper)return
   const b=document.createElement('button')
   b.type='button'
   b.textContent='Change'
   b.setAttribute('aria-label','Change '+s.Shown+' '+s.Type)
   b.onclick=()=>{
    const form=(el('records-change') as HTMLFormElement).elements,put=(name:string,value:string)=>(form.namedItem(name) as HTMLInputElement).value=value
    put('action','set');put('name',s.Name);put('type',s.Type);put('ttl',String(s.TTL));put('value',s.Values.join('\n'))
    chooseRecordAction()
    ;(el('records-panel') as HTMLDetailsElement).open=true
    ;(form.namedItem('value') as HTMLElement).focus()
   }
   rows[i].cells[4].append(b)
  })
 }catch(err){if(started===session)el('records-status').textContent=(err as Error).message}
}
function chooseRecordAction(){
 const form=(el('records-change') as HTMLFormElement).elements,value=form.namedItem('value') as HTMLTextAreaElement
 const gone=(form.namedItem('action') as HTMLSelectElement).value==='delete'
 el('records-values').hidden=gone
 value.required=!gone
}
chooseRecordAction()
;((el('records-change') as HTMLFormElement).elements.namedItem('action') as HTMLSelectElement).onchange=chooseRecordAction
async function checkRecordSheet(rows:string){
 const started=session,Until=input('records-until').value.trim()
 recordSheet=''
 el('records-submit').hidden=true
 el('records-preview').replaceChildren()
 try{
  const c=await recordCall('preview',{Rows:rows,Until})
  if(started!==session)return
  recordSheet=rows
  recordUntil=Until
  recordID='rec-'+crypto.randomUUID().slice(0,13)
  const place=document.createElement('div')
  place.id='records-preview-rows'
  el('records-preview').append(lines([...c.Notes,...c.Views,...(c.Until?['zonectl takes this back at '+c.Until+' without another approval.']:[])]),place)
  setRows(place.id,c.Sets)
  el('records-submit').hidden=false
  message('This is what would change. Give a reason to ask for it.')
 }catch(err){if(started===session)message((err as Error).message)}
}
el('records-change').onsubmit=e=>{
 e.preventDefault()
 const data=new FormData(el('records-change') as HTMLFormElement),get=(k:string)=>String(data.get(k)??'').trim()
 const cell=(v:string)=>'"'+v.replaceAll('"','""')+'"'
 const values=get('action')==='delete'?['']:get('value').split('\n').map(v=>v.trim()).filter(Boolean)
 void checkRecordSheet(['action,name,type,ttl,value',...values.map(v=>[get('action'),get('name'),get('type'),get('action')==='delete'?'':get('ttl'),v].map(cell).join(','))].join('\n'))
}
el('records-sheet').onsubmit=async e=>{
 e.preventDefault()
 const file=input('records-csv').files?.[0]
 if(file)await checkRecordSheet(await file.text())
}
el('records-submit').onsubmit=async e=>{
 e.preventDefault()
 const form=el('records-submit') as HTMLFormElement,button=form.querySelector('button')!,started=session
 button.disabled=true
 try{
  const c=await recordCall('propose',{ID:recordID,Rows:recordSheet,Until:recordUntil,Reason:String(new FormData(form).get('reason'))})
  if(started!==session)return
  form.reset()
  form.hidden=true
  recordSheet=''
  input('records-until').value=''
  el('records-preview').replaceChildren()
  ;(el('records-change') as HTMLFormElement).reset()
  chooseRecordAction()
  await changes()
  message(c.ID+' waits for approval by another person.')
 }catch(err){if(started===session)message((err as Error).message)}
 finally{button.disabled=false}
}
type NetBlock={Domain:string,Prefix:string,Kind:string,Name:string,Owner:string,VLAN?:number,Group?:string,Team?:string[],Reviewers?:string[],Fields?:Record<string,string>,Note?:string}
type NetRow=NetBlock&{Depth:number,Largest?:string,Percent:number,Hosts:string,Ask:boolean,Sites:{Site:string,Devices:number,Percent:number,Problem:string,Saved:string|null,Old:boolean}[]}
type NetDiff={Before?:NetBlock,After?:NetBlock}
type NetRequest={ID:string,Revision:string,Reason:string,State:string,Requester:string,Decider:string,Proposed:string,Decided?:string,Answer:string,Summary:string[],Rows:NetDiff[],Notes:string[],Current:boolean,May:string[]}
type NetReport={Entries:NetRow[],Requests:NetRequest[],Findings:{Where:string,Problem:string,Action:string}[],Next:string}
const netCall=(Action:string,x:{ID?:string,Rows?:string,Revision?:string,Reason?:string}={})=>api('networks',JSON.stringify({Action,ID:'',Rows:'',Revision:'',Reason:'',...x}))
const netShown=500
let netSheet=''
let netID='' // stays the same until the request is stored, so a second click asks for nothing new
let netSequence=0
function resetNetworks(){
 netSequence++
 netSheet=''
 for(const id of ['networks-list','networks-findings','networks-requests','networks-preview','networks-next'])el(id).replaceChildren()
 for(const id of ['networks-change','networks-sheet','networks-submit','networks-find'])(el(id) as HTMLFormElement).reset()
 el('networks-submit').hidden=true
 resetRenumber()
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
// pages draws the first rows and a button for the next ones. Whoever approves a
// long list must be able to read all of it, so it reports when that is done.
function pages(id:string,head:string[],rows:string[][],read:(all:boolean)=>void=()=>{}){
 table(id,head,rows.slice(0,netShown))
 let shown=Math.min(rows.length,netShown)
 read(shown===rows.length)
 if(shown===rows.length)return
 const more=document.createElement('button'),body=el(id).querySelector('tbody')!
 const label=()=>{more.textContent='Show '+Math.min(netShown,rows.length-shown)+' more of '+rows.length}
 more.type='button'
 label()
 more.onclick=()=>{
  for(const cells of rows.slice(shown,shown+netShown)){const r=body.insertRow();for(const v of cells)r.insertCell().textContent=v}
  shown=Math.min(rows.length,shown+netShown)
  if(shown<rows.length)label();else more.remove()
  read(shown===rows.length)
 }
 el(id).append(more)
}
const netRows=(id:string,rows:NetDiff[],read?:(all:boolean)=>void)=>pages(id,['Network','Change','Now','After approval'],rows.map(netDiff),read)
async function drawNetworks(query=''){
 const sequence=++netSequence
 const r=await api('networks'+(query?'?q='+encodeURIComponent(query):'')) as NetReport
 if(sequence!==netSequence)return
 el('networks-next').textContent=query?(r.Entries.length?r.Entries.length+' entries match '+query+'.':'No entry of the network plan matches. That does not show that an address is free.'):r.Next
 const shown=r.Entries.slice(0,netShown)
 el('networks-list').replaceChildren()
 if(shown.length){
  table('networks-list',['Network','Name and owner','VLAN','Use','Details','Change'],shown.map(e=>['\u2003'.repeat(query?0:e.Depth)+(e.Prefix||e.Domain)+(query&&e.Prefix?'\n'+e.Domain:'')+(e.Kind==='network'?'':'\n'+'\u2003'.repeat(query?0:e.Depth)+netKinds[e.Kind]),[e.Name,e.Owner].filter(Boolean).join('\n'),netVLAN(e),netUse(e),netDetails(e),'']))
  const lines=el('networks-list').querySelectorAll<HTMLTableRowElement>('tbody tr')
  shown.forEach((e,i)=>{
   if(!e.Ask)return
   const b=document.createElement('button')
   b.type='button'
   b.textContent='Choose '+(e.Prefix||e.Domain)
   b.onclick=()=>{
    const form=(el('networks-change') as HTMLFormElement).elements
    ;(form.namedItem('domain') as HTMLInputElement).value=e.Domain
    ;(form.namedItem('prefix') as HTMLInputElement).value=e.Prefix
    ;(form.namedItem('action') as HTMLSelectElement).value=e.Kind==='container'?'next':e.Prefix?'split':'add'
    chooseNetAction()
    ;(el('networks-panel') as HTMLDetailsElement).open=true
    ;(form.namedItem('action') as HTMLSelectElement).focus()
   }
   lines[i].cells[5].append(b)
  })
 }
 if(r.Entries.length>netShown){const p=document.createElement('p');p.textContent='The first '+netShown+' of '+r.Entries.length+' entries are shown. Search for the others.';el('networks-list').append(p)}
 if(query)return
 el('networks-findings-title').hidden=!r.Findings.length
 el('networks-findings').replaceChildren()
 if(r.Findings.length)table('networks-findings',['Where','Observation','Next action'],r.Findings.map(f=>[f.Where,f.Problem,f.Action]))
 el('networks-requests-title').hidden=!r.Requests.length
 const refocus=keepFocus(),dest=el('networks-requests')
 const opened=new Set([...dest.querySelectorAll<HTMLDetailsElement>('details[open]')].map(d=>d.id))
 dest.replaceChildren()
 for(const c of r.Requests){
  const panel=document.createElement('details'),title=document.createElement('summary'),about=document.createElement('p'),rows=document.createElement('div')
  panel.id='network:'+c.ID // no request ID contains a colon
  panel.open=opened.has(panel.id)||c.May.includes('approve')
  title.textContent=c.ID+' · '+c.State+' · '+c.Requester
  about.textContent=c.Reason+'\n'+c.Summary.join('.\n')+'.\nAsked '+c.Proposed+(c.Decided?'\nDecided '+c.Decided+' by '+c.Decider+(c.Answer?'. '+c.Answer:''):c.Current?'':'\nThe plan changed after this request was made. Withdraw it and ask again.')
  rows.id='network-rows:'+c.ID
  panel.append(title,about,...ticketLinks('net/'+c.ID))
  if(c.Notes.length){
   const list=document.createElement('ul')
   for(const n of c.Notes){const li=document.createElement('li');li.textContent=n;list.append(li)}
   panel.append(list)
  }
  panel.append(rows)
  dest.append(panel)
  const wait=document.createElement('p')
  wait.textContent='Show all entries before you approve.'
  let approve:HTMLButtonElement|undefined,all=true
  const allow=()=>{wait.hidden=all;if(approve)approve.disabled=!all}
  if(c.Rows.length)netRows(rows.id,c.Rows,done=>{all=done;allow()})
  const decide=(label:string,action:string,reason?:HTMLInputElement)=>{
   const b=document.createElement('button')
   b.type='button'
   b.textContent=label
   b.onclick=async()=>{
    if(reason&&!reason.reportValidity())return
    b.disabled=true
    try{
     await netCall(action,{ID:c.ID,Revision:c.Revision,Reason:reason?.value??''})
     if(reason)drafts.delete(reason.dataset.draft!)
     await drawNetworks()
     if(!el('estate').hidden)await drawEstate()
     message(c.ID+(action==='approve'?' is approved. The network plan has changed. Nothing changed at the DNS and DHCP servers.':' is withdrawn.'))
    }catch(err){message((err as Error).message);b.disabled=false}
   }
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
 netSheet=''
 el('networks-submit').hidden=true
 el('networks-preview').replaceChildren()
 try{
  const c=await netCall('preview',{Rows:rows}) as NetRequest
  netSheet=rows
  netID='net-'+crypto.randomUUID().slice(0,13)
  const text=document.createElement('p'),place=document.createElement('div')
  text.textContent=[...c.Summary,...c.Notes].join('\n')
  text.className='lines'
  place.id='networks-preview-rows'
  el('networks-preview').append(text,place)
  netRows(place.id,c.Rows)
  el('networks-submit').hidden=false
  message('This is what would change. Give a reason to ask for approval.')
 }catch(err){message((err as Error).message)}
}
el('networks-change').onsubmit=e=>{
 e.preventDefault()
 const data=[...new FormData(el('networks-change') as HTMLFormElement)].map(([k,v])=>[k,String(v)])
 const cell=(v:string)=>'"'+v.replaceAll('"','""')+'"'
 void checkNetworks([data.map(x=>cell(x[0])),data.map(x=>cell(x[1]))].map(x=>x.join(',')).join('\n'))
}
el('networks-sheet').onsubmit=async e=>{
 e.preventDefault()
 const file=input('networks-csv').files?.[0]
 if(file)await checkNetworks(await file.text())
}
el('networks-submit').onsubmit=async e=>{
 e.preventDefault()
 const form=el('networks-submit') as HTMLFormElement,button=form.querySelector('button')!
 button.disabled=true
 try{
  const c=await netCall('propose',{ID:netID,Rows:netSheet,Reason:String(new FormData(form).get('reason'))}) as NetRequest
  form.reset()
  form.hidden=true
  netSheet=''
  el('networks-preview').replaceChildren()
  ;(el('networks-change') as HTMLFormElement).reset()
  chooseNetAction()
  await drawNetworks()
  message(c.ID+' waits for approval by another person.')
 }catch(err){message((err as Error).message)}
 finally{button.disabled=false}
}
el('networks-find').onsubmit=e=>{
 e.preventDefault()
 drawNetworks(input('networks-term').value.trim()).catch(err=>message((err as Error).message))
}
el('networks-download').onclick=async()=>{
 try{
  const {Sheet}=await api('networksheet') as {Sheet:string}
  const a=document.createElement('a')
  a.href=URL.createObjectURL(new Blob([Sheet],{type:'text/csv'}))
  a.download='networks.csv'
  a.click()
  URL.revokeObjectURL(a.href)
 }catch(err){message((err as Error).message)}
}
type Renumbering={From:string,To:string,Checked:string,Ready:boolean,Problems:string[],Notes:string[],Devices:{Name:string,Device:string,Owner:string,From:string,To:string,State:string,Change?:string,Note?:string}[],Dynamic:number,Room:number,Records:{Zone:string,Name:string,Type:string,TTL:number,From:string,To:string,Note?:string}[],Settings:string[],Steps:{When:string,What:string}[],Leases:number,LastLease?:string}
function resetRenumber(){
 for(const id of ['renumber-status','renumber-problems','renumber-steps','renumber-devices','renumber-records','renumber-notes'])el(id).replaceChildren()
}
el('renumber-form').onsubmit=async e=>{
 e.preventDefault()
 resetRenumber()
 el('renumber-status').textContent='Reading both networks.'
 try{
  const r=await api('renumber',JSON.stringify({Target:String(new FormData(el('renumber-form') as HTMLFormElement).get('Target'))})) as Renumbering
  const list=(id:string,items:string[])=>el(id).replaceChildren(...items.map(text=>{const li=document.createElement('li');li.textContent=text;return li}))
  const moved=r.Devices.filter(d=>d.State==='moved').length
  el('renumber-status').textContent=(r.Ready?'Nothing known stands against the move from ':'Not ready to move from ')+r.From+' to '+r.To+'. '+moved+' of '+r.Devices.length+' devices with a fixed address have moved. '+r.Leases+(r.Leases===1?' active lease':' active leases')+' and '+r.Records.length+(r.Records.length===1?' record':' records')+' still use the old network.'+(r.LastLease?' The last lease ends '+r.LastLease+'.':'')+' Checked '+r.Checked+'.'
  list('renumber-problems',r.Problems)
  table('renumber-steps',['When','What to do'],r.Steps.map(s=>[s.When,s.What]))
  if(r.Devices.length)table('renumber-devices',['Device','Now','New address','State','Note'],r.Devices.map(d=>[(d.Name||'No name')+'\n'+d.Device+(d.Owner?'\n'+d.Owner:''),d.From,d.To||'None',d.State,[d.Note??'',d.Change?'Managed by zonectl as '+d.Change:''].filter(Boolean).join('\n')]))
  if(r.Records.length)table('renumber-records',['Record','Lifetime','Now','New value','Note'],r.Records.map(x=>[x.Name+'\n'+x.Type,x.TTL+' s',x.From,x.To||'Decide by hand',x.Note??'']))
  list('renumber-notes',[...r.Settings,...r.Notes])
 }catch(err){el('renumber-status').textContent=(err as Error).message}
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
 for(const id of ['signing-next','signing-changes','signing-zones'])el(id).replaceChildren()
 ;(el('signing-form') as HTMLFormElement).reset()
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
 const refocus=keepFocus()
 el('signing-changes').replaceChildren()
 for(const c of r.Changes){
  const panel=document.createElement('details'),title=document.createElement('summary'),about=document.createElement('p'),next=document.createElement('p')
  panel.open=!['verified','stopped','cancelled','abandoned'].includes(c.State)
  title.textContent=[c.Zone,keyKinds[c.Kind]??c.Kind,c.State,c.ID].join(' · ')
  about.className='lines'
  about.textContent=c.Requester+': '+c.Reason+'\nAsked '+c.Proposed+(c.Approver?'\nApproved by '+c.Approver:'')+(c.Old.length?'\nKey before '+keyTags(c.Old.map(k=>k.DS)):'')+(c.New?'\nNew key '+keyTags([c.New.DS]):'')+(c.Answer?'\n'+c.Answer:'')
  next.textContent=c.Next.Text
  panel.append(title,about,...ticketLinks('key/'+c.ID),next)
  if(c.Sheet)panel.append(dsText(c.Sheet))
  const act=(label:string,Action:string,reason?:HTMLInputElement,into:HTMLElement=panel)=>{
   const b=document.createElement('button')
   b.type='button'
   b.textContent=label
   b.onclick=async()=>{
    if(reason&&!reason.reportValidity())return
    b.disabled=true
    const started=session
    try{
     const done=await api('signing',JSON.stringify({Action,ID:c.ID,Zone:'',Kind:'',Revision:c.Revision,Reason:reason?.value??''})) as KeyChange
     if(reason)drafts.delete(reason.dataset.draft!)
     if(started!==session)return
     message(done.ID+' · '+done.State+'. '+done.Next.Text)
    }catch(err){if(started===session)message((err as Error).message)}
    if(started===session)await drawSigning().catch(err=>{el('signing-next').textContent=(err as Error).message})
   }
   into.append(b)
  }
  if(c.May.includes('approve'))act('Approve this key change','approve')
  if(c.May.includes('next'))act('Take the next step','next')
  if(c.May.includes('check'))act('Look again','check')
  for(const [action,label] of [['stop','Go back to the state before'],['abandon','Give up and leave the keys as they are'],['cancel',c.May.includes('approve')?'Reject this key change':'Cancel this key change']])if(c.May.includes(action)){
   const {field,wrap}=textField(label+', reason','key-'+action+'/'+c.ID)
   act(label,action,field,line(panel,wrap))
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
el('signing-read').onclick=async()=>{
 const button=el('signing-read') as HTMLButtonElement,started=session
 button.disabled=true
 try{await drawSigning()}
 catch(e){if(started===session)el('signing-next').textContent=(e as Error).message}
 finally{button.disabled=false}
}
el('signing-form').onsubmit=async e=>{
 e.preventDefault()
 const form=el('signing-form') as HTMLFormElement,data=new FormData(form),button=form.querySelector('button')!,started=session
 button.disabled=true
 try{
  const c=await api('signing',JSON.stringify({Action:'propose',ID:keyID,Zone:String(data.get('zone')),Kind:String(data.get('kind')),Revision:'',Reason:String(data.get('reason'))})) as KeyChange
  keyID='key-'+crypto.randomUUID().slice(0,13)
  if(started!==session)return
  form.reset()
  message(c.ID+' waits for approval by another person.')
  await drawSigning()
 }catch(err){if(started===session)message((err as Error).message)}
 finally{button.disabled=false}
}
el('domains-check').onclick=async()=>{
 const button=el('domains-check') as HTMLButtonElement
 button.disabled=true
 message('Asking the configured parent and domain servers.')
 try{drawDomains(await api('delegation','{"Check":"now"}') as DomainReport,'operator');message(!el('domains-list').childElementCount?'There was nothing to check. Save a domain register, or configure the domains to watch.':'Delegation checked. The results are in the table.')}
 catch(e){message((e as Error).message)}
 finally{button.disabled=false}
}
el('domains-form').onsubmit=async e=>{
 e.preventDefault()
 const file=input('domains-csv').files?.[0]
 if(!file)return
 try{drawDomains(await api('register',await file.text()) as DomainReport,'operator');(el('domains-form') as HTMLFormElement).reset();message('Domain register saved.')}
 catch(e){message((e as Error).message)}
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
// Lists are redrawn after each action. Text that someone is typing at that
// moment, and the cursor, must survive it.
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
function keepFocus(){
 const old=document.activeElement
 if(!(old instanceof HTMLInputElement)||!old.dataset.draft)return ()=>{}
 const at=old.selectionStart
 return ()=>{
  const now=document.querySelector<HTMLInputElement>('input[data-draft="'+CSS.escape(old.dataset.draft!)+'"]')
  if(now&&now!==old){now.focus();now.setSelectionRange(at,at)}
 }
}
// A freeze starts and ends by the clock, so its text must not wait for a reload.
let freezes:FreezeEntry[]=[]
function drawFreezeNow(){
 const now=Date.now(),open=freezes.filter(f=>!f.LiftedBy)
 const active=open.filter(f=>Date.parse(f.From)<=now&&now<Date.parse(f.Until)).sort((a,b)=>Date.parse(b.Until)-Date.parse(a.Until))[0]
 const next=open.filter(f=>Date.parse(f.From)>now).sort((a,b)=>Date.parse(a.From)-Date.parse(b.From))[0]
 el('freeze-now').textContent=active?'New changes are frozen until '+active.Until+'. '+active.Reason:next?'No freeze is in force now. The next one starts at '+next.From+'. '+next.Reason:'No freeze is in force.'
 document.querySelectorAll<HTMLElement>('[data-freeze]').forEach(x=>{
  const f=freezes.find(f=>f.ID===x.dataset.freeze)
  if(f&&!f.LiftedBy)x.textContent=Date.parse(f.From)>now?'Planned':now<Date.parse(f.Until)?'In force':'Ended'
 })
}
setInterval(drawFreezeNow,5000)
async function drawWindows(role:string){
 const w=await api('windows') as WindowReport
 freezes=w.Freezes
 drawFreezeNow()
 el('freeze-panel').hidden=!['operator','approver'].includes(role)
 const shown=w.Freezes.filter(f=>f.LiftedBy||Date.parse(f.Until)>Date.parse(w.Now)).slice(-20)
 const refocus=keepFocus()
 el('freeze-list').replaceChildren()
 if(shown.length){
  table('freeze-list',['Freeze','Reason','Set by','Status'],shown.map(f=>[f.From+'\n'+f.Until,f.Reason,f.By,f.LiftedBy?'Lifted by '+f.LiftedBy+'\n'+f.LiftedCause:Date.parse(f.From)>Date.parse(w.Now)?'Planned':'In force']))
  const rows=el('freeze-list').querySelectorAll<HTMLTableRowElement>('tbody tr')
  shown.forEach((f,i)=>{
   if(!f.LiftedBy){
    // Only this part changes with the clock. The button beside it stays.
    const state=document.createElement('span')
    state.dataset.freeze=f.ID
    state.textContent=rows[i].cells[3].textContent
    rows[i].cells[3].replaceChildren(state)
   }
   if(f.LiftedBy||role!=='approver')return
   const {field,wrap}=textField('Reason to lift','lift/'+f.ID)
   const button=document.createElement('button')
   button.textContent='Lift this freeze'
   button.onclick=async()=>{
    if(!field.reportValidity())return
    try{await api('unfreeze',JSON.stringify({ID:f.ID,Reason:field.value}));drafts.delete('lift/'+f.ID);await changes();message('Freeze lifted.')}
    catch(err){message(String(err))}
   }
   rows[i].cells[3].append(document.createElement('br'),wrap,button)
  })
 }
 refocus()
 el('schedule-list').replaceChildren()
 const plans=w.Schedules.slice(-20)
 if(plans.length)table('schedule-list',['Scheduled change','Window','Set by','Status'],plans.map(s=>[s.ID,s.Start+'\n'+s.Until,s.By,s.State+(s.After?.length?', after '+s.After.map(n=>n.ID+' is '+n.State).join(', '):'')+(s.Attempts?', attempt '+s.Attempts:'')+(s.Last?'\n'+s.Last:'')]))
 return w
}
el('freeze-form').onsubmit=async e=>{
 e.preventDefault()
 const form=el('freeze-form') as HTMLFormElement
 const data=new FormData(form)
 try{
  await api('freeze',JSON.stringify({ID:'freeze-'+crypto.randomUUID(),From:utc(String(data.get('From'))),Until:utc(String(data.get('Until'))),Reason:String(data.get('Reason'))}))
  form.reset()
  await changes()
  message('Freeze recorded.')
 }catch(err){message(err instanceof Error?err.message:String(err))}
}
async function changes(){
 resetSearch()
 clearCapacity()
 const user=await api('identity')
 signedIn('Signed in as '+user.ID+' ('+user.Role+')')
 tickets=user.Tickets?await api('tickets').catch(()=>[]) as Ticket[]:[]
 el('live-presets').hidden=user.Role!=='operator'
 el('pd-capacity').hidden=!user.IPv6
 el('import').hidden=user.Role!=='operator'
 el('netbox').hidden=user.Role!=='operator'||!user.PlanSource
 el('save-csv').hidden=!!user.PlanSource
 el('move').hidden=!user.Move
 el('renumber').hidden=user.Role!=='operator'
 el('networks').hidden=!user.Networks
 el('signing').hidden=!user.Signing
 policyZone=user.Policy??''
 el('records-hint').hidden=!user.Policy&&!user.Access
 el('records-hint').textContent=[user.Policy?'To block or allow a name of others, choose the type POLICY and one of the values block, empty, allow, drop, tcp or redirect ADDRESS.':'',user.Access?'To change who may ask the resolver, choose the name resolver, the type ACCESS and a network as value.':''].filter(Boolean).join(' ')
 for(const [on,type] of [[user.Policy,'POLICY'],[user.Access,'ACCESS']] as const){
  const list=el('record-types'),old=[...list.querySelectorAll('option')].find(o=>o.value===type)
  if(on&&!old)list.append(new Option(type,type))
  if(!on)old?.remove()
 }
 // Silent servers take seconds, so nothing else waits for this look.
 if(user.Signing){const started=session;void drawSigning().catch(err=>{if(started===session)el('signing-next').textContent=(err as Error).message})}
 await drawRecordChanges(user.Role).catch(err=>{el('records-next').textContent=(err as Error).message})
 // The rest of this site must stay usable while the plan cannot be read.
 if(user.Networks)await drawNetworks().catch(err=>{el('networks-next').textContent=(err as Error).message})
 moveUser=user
 if(restoreRole!==user.Role)resetRestore(user.Role)
 el('plan-owner').textContent=user.PlanSource
 el('export').hidden=user.Role!=='operator'
 const network=current?.Snapshot.Network
 const snapshot=current?.Snapshot
 const readOnly=(snapshot?.DNS&&!snapshot.ZoneUpdates)||snapshot?.DHCPServer||network?.DDNS||network?.HA||current?.Snapshot.Peer||network?.Restricts?.length
 const actionRole=readOnly?undefined:user.Role
 el('observer').hidden=actionRole!=='observer'
 el('request-panel').hidden=actionRole!=='requester'
 el('bulk-panel').hidden=actionRole!=='requester'
 offerTemplates(user.Templates??[])
 el('identifier').textContent=user.Identifier
 el('views').hidden=!user.Views
 views=user.Views?await api('views'):[]
 if(user.Views)drawViews()
 el('validator').hidden=!user.Validation
 if(user.Validation){
  const status=await api('validation')
  el('decision').textContent=(status.Ready?'Validated at '+status.Source.Location:status.Source.Problem)+' · '+status.Source.Observed
  table('chain',['Parent DS tags','Child DNSKEY tags','Matching tags','Active signatures','Resolver'],[[status.ParentTags,status.PublishedTags,status.MatchedTags,status.SigningTags].map(list=>list?.join(', ')||'None observed').concat(status.ResolverStatus||'Unavailable')])
 }
 el('ipv6').hidden=!user.IPv6
 resetV6()
 if(user.IPv6)await loadV6()
 drawDomains(await api('domains') as DomainReport,user.Role)
 const windows=await drawWindows(user.Role)
 const list:Work[]=await api('changes')
 drawBatches(list,actionRole)
 const dest=el('proposals')
 // Keep the reader's place when the list refreshes after an action.
 const refocus=keepFocus()
 const opened=new Set([...dest.querySelectorAll<HTMLDetailsElement>(':scope > details[open]')].map(d=>d.id))
 dest.replaceChildren()
 for(const {Plan:p,State:state,Revision} of list){
  const panel=document.createElement('details')
  panel.id='change-'+p.ID
  panel.open=opened.has(panel.id)
  const heading=document.createElement('summary')
  heading.textContent=p.Claim.Name+' · '+p.Claim.Address+' · '+state
  const info=document.createElement('p')
  info.textContent=p.Requester+' requested '+p.Claim.Device+' for '+p.Claim.Owner+' until '+p.RetireOn+'. '+p.Reason
  const revision=document.createElement('code')
  revision.textContent='Revision '+Revision
  const steps=document.createElement('div')
  steps.id='steps-'+p.ID
  panel.append(heading,info,...ticketLinks(p.ID),revision,steps)
  dest.append(panel)
  table(steps.id,['Service','Target','Before','After','Recovery'],p.Steps.map(s=>[s.Provider,s.Target,s.Before,s.After,s.Recovery]))
  const evidence=document.createElement('details')
  const log=document.createElement('div')
  const title=document.createElement('summary')
  title.textContent='View change history and observations'
  evidence.append(title,log)
  panel.append(evidence)
  evidence.ontoggle=async()=>{
   if(evidence.open){
    try{drawHistory(log,await api('evidence?id='+p.ID) as HistoryEvent[])}
    catch(err){log.textContent=String(err)}
   }
  }
  const action=(label:string,path:string,reason?:HTMLInputElement)=>{
   const button=document.createElement('button')
   button.textContent=label
   button.onclick=async()=>{
    if(reason&&!reason.reportValidity())return
    button.disabled=true
    try{
     const result=await api(path,JSON.stringify({ID:p.ID,Revision,Reason:reason?.value}))
     if(reason)drafts.delete(reason.dataset.draft!)
     await changes()
     message(p.Claim.Name+' · '+result.State)
    }catch(err){message(String(err));button.disabled=false}
   }
   panel.append(button)
  }
  if(actionRole==='requester'&&samePerson(user.ID,p.Requester)&&state==='verified'){
   const {field:reason,wrap}=textField('Retirement reason','retire/'+p.ID)
   panel.append(wrap)
   action('Request retirement','retire',reason)
  }
  if(actionRole==='approver'&&state==='retire-proposed')action('Approve retirement','review')
  if(actionRole==='operator'&&['retire-approved','withdrawing-A','withdrawing-PTR','unreserving','persisting-retirement','removed'].includes(state))action('Withdraw approved values','withdraw')
  if(state==='on-hold'){
   const history=await api('evidence?id='+p.ID)
   const hold=history.filter((e:{Kind:string})=>e.Kind==='hold').at(-1)?.Body
   const summary=document.createElement('p')
   const stamp=(epoch:number)=>epoch?new Date(epoch*1000).toISOString():'No active lease observed'
   if(hold)summary.textContent='Lease expiry '+stamp(hold.LeaseUntil)+' · Cache deadline '+stamp(hold.CacheUntil)+' · Earliest release '+stamp(hold.HoldUntil)
   panel.append(summary)
   const lines=[...(hold?.Reasons??[]),...(hold?.Notes??[])]
   if(lines.length){
    const list=document.createElement('ul')
    for(const reason of lines){
     const item=document.createElement('li')
     item.textContent=reason
     list.append(item)
    }
    panel.append(list)
   }
   if(actionRole==='operator')action('Check for safe release','release')
  }
  const planned=windows.Schedules.find(s=>s.ID===p.ID&&s.Revision===Revision&&['waiting','running'].includes(s.State))
  if(planned&&['operator','approver'].includes(actionRole??'')){
   const {field,wrap}=textField('Reason to cancel the schedule','unschedule/'+p.ID)
   const button=document.createElement('button')
   button.textContent='Cancel schedule'
   button.onclick=async()=>{
    if(!field.reportValidity())return
    try{await api('unschedule',JSON.stringify({ID:p.ID,Revision,Reason:field.value}));drafts.delete('unschedule/'+p.ID);await changes();message('Schedule cancelled.')}
    catch(err){message(String(err))}
   }
   panel.append(wrap,button)
  }
  const role=user.Role
  if(['proposed','approved'].includes(state)&&(role==='approver'||role==='requester'&&samePerson(user.ID,p.Requester))){
   const {field,wrap}=textField(role==='approver'?'Reason to reject':'Reason to cancel the request','cancel/'+p.ID)
   const button=document.createElement('button')
   button.textContent=role==='approver'?'Reject this request':'Cancel this request'
   button.onclick=async()=>{
    if(!field.reportValidity())return
    try{await api('cancel',JSON.stringify({ID:p.ID,Revision,Reason:field.value}));drafts.delete('cancel/'+p.ID);await changes();message(p.Claim.Name+' · cancelled. The address is free again.')}
    catch(err){message(String(err))}
   }
   panel.append(wrap,button)
  }
  if(!['proposed','approved','retired','cancelled','superseded'].includes(state)){
   const result=document.createElement('p')
   const button=document.createElement('button')
   button.textContent='Compare with live systems'
   button.onclick=async()=>{
    button.disabled=true
    result.textContent='Checking.'
    try{
     const c=await api('device?id='+p.ID) as {Complete:boolean,Expected:boolean,Checked:string,Drift:string[],Elsewhere:{Location:string,Server:string,Type:string,Status:string,Values:string[],Observed:string,Recent:boolean,Agrees:boolean}[]}
     result.textContent=c.Checked+'\n'+(!c.Complete?'A source did not answer. This check proves nothing.':!c.Expected?'This change is in progress, so there is no finished state to compare. Use Check live state and retry to continue it.':c.Drift.length?'Differences: '+c.Drift.join('. ')+'.':'The reservation, both records and all answers match.')+c.Elsewhere.map(x=>'\n'+x.Location+' saw '+(x.Values.join(', ')||x.Status)+' for '+x.Type+' at '+x.Server+', '+x.Observed+(x.Recent?'':' (old)')+(x.Agrees?'':'. This differs.')).join('')
    }catch(err){result.textContent=String(err)}
    button.disabled=false
   }
   panel.append(button,result)
  }
  if(actionRole==='operator'&&['approved','retire-approved'].includes(state)&&!planned){
   const start=textField('Start (UTC)','start/'+p.ID),until=textField('Latest finish (UTC)','until/'+p.ID),after=textField('Only after these changes (IDs, optional)','after/'+p.ID)
   after.field.required=false
   const button=document.createElement('button')
   button.textContent='Schedule this change'
   button.onclick=async()=>{
    if(!start.field.reportValidity()||!until.field.reportValidity())return
    try{
     await api('schedule',JSON.stringify({ID:p.ID,Revision,Start:utc(start.field.value),Until:utc(until.field.value),After:after.field.value.split(/[\s,]+/).filter(Boolean)}))
     drafts.delete('after/'+p.ID)
     drafts.delete('start/'+p.ID)
     drafts.delete('until/'+p.ID)
     await changes()
     message('Scheduled. It runs inside this window or not at all.')
    }catch(err){message(err instanceof Error?err.message:String(err))}
   }
   panel.append(start.wrap,until.wrap,after.wrap,button)
  }
  if(actionRole==='operator'&&['approved','reserving','persisting','publishing-A','publishing-PTR'].includes(state)){
   const apply=document.createElement('button')
   apply.textContent=state==='approved'?'Apply approved change':'Check live state and retry'
   apply.onclick=async()=>{
    try{
     await api('apply',JSON.stringify({ID:p.ID,Revision}))
     message('Published. Waiting for acquisition, renewal and DNS observations.')
    }catch(err){message(String(err))}
    await changes()
   }
   panel.append(apply)
  }
  if(actionRole==='approver'&&state==='proposed'){
   const button=document.createElement('button')
   button.textContent='Approve this revision'
   button.onclick=async()=>{
    try{
     await api('approve',JSON.stringify({ID:p.ID,Revision}))
     await changes()
     message('Approved. Provider execution is a separate step.')
    }catch(err){message(String(err))}
   }
   panel.append(button)
  }
 }
 refocus()
 if(!el('estate').hidden)await drawEstate()
}

type InventoryEntry=Assignment & {Kind:string,Detail:string,Matched:boolean,ChangeID?:string}
type Matches={Current:boolean,Checked:string,Sources:Source[],Matches:number,Entries:InventoryEntry[]}
let searchResults:Matches|undefined
let searchSequence=0
function resetSearch(){
 searchSequence++
 input('term').value=''
 el('results').replaceChildren()
 searchResults=undefined
 el('lookup-status').textContent='Search the last saved observations and device changes for this site.'
}
function updateSearchStatus(){
 if(!searchResults)return
 const {Current,Checked,Sources,Matches,Entries}=searchResults
 const recent=Current&&(Sources??[]).every(fresh)
 const counts=Matches?Matches+' direct · '+(Entries.length-Matches)+' related.':'No match in the saved inventory.'
 const warning=recent?'Provider data was current when checked.':'Provider data is missing or expired. Save fresh observations.'
 el('lookup-status').textContent=counts+' Checked '+new Date(Checked).toLocaleTimeString()+'. '+warning+' A match or absence cannot prove availability.'
}
el('disconnect').onclick=()=>{
 void fetch('/v1/logout',{method:'POST',headers:{Authorization:'Bearer '+token},body:'{}',keepalive:true}).catch(()=>{})
 session++
 token=''
 current=undefined
 resetCapacity()
 resetSearch()
 el('workspace').hidden=true
 window.location.replace('/')
}
el('lookup-form').onsubmit=async event=>{
 event.preventDefault()
 const term=input('term').value.trim()
 const sequence=++searchSequence
 searchResults=undefined
 el('results').replaceChildren()
 if(!term){el('lookup-status').textContent='Enter a search term.';return}
 el('lookup-status').textContent='Searching saved observations…'
 try{
  const result=await api('search?q='+encodeURIComponent(term)) as Matches
  if(sequence!==searchSequence)return
  searchResults=result
  updateSearchStatus()
  if(!result.Entries.length)return
  table('results',['Relationship','Source','Address and name','Owner and device','Observation or next action'],
   result.Entries.map(e=>[e.Matched?'Direct':'Related',e.Kind,[e.Address,e.Name].filter(Boolean).join('\n'),
   [e.Owner,e.Device,e.Tags].filter(Boolean).join('\n'),e.Detail]))
  const rows=el('results').querySelectorAll<HTMLTableRowElement>('tbody tr')
  result.Entries.forEach((e,i)=>{
   if(!e.ChangeID)return
   const link=document.createElement('a')
   link.href='#change-'+e.ChangeID
   link.textContent='Review change '+e.ChangeID
   link.onclick=event=>{
    event.preventDefault()
    const panel=el('change-'+e.ChangeID) as HTMLDetailsElement|null
    if(!panel){
     el('lookup-status').textContent='This change arrived after the page loaded. Reload inventory to inspect it.'
     return
    }
    panel.open=true
    panel.querySelector('summary')?.focus()
    panel.scrollIntoView({block:'start'})
   }
   rows[i].cells[4].append(document.createElement('br'),link)
  })
 }catch(error){if(sequence===searchSequence)el('lookup-status').textContent=String(error)}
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
 el('scope6').textContent=[scope.Subnet,scope.Delegation,s.Location,stamp].join(' · ')
 el('coverage6').textContent=coverage?
  'Entire pool at observation · '+coverage.Active+' active /'+scope.DelegatedBits+' delegations out of '+coverage.Total+' · '+coverage.Other+' other lease records. A matching prefix does not identify an individual host.':
  'Current usage unavailable. Never infer availability from a missing or expired observation.'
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
  table('leases6',['Resource','Type','Lease start','Valid until','Kea state'],
   result.Leases.map(l=>[l.Resource,l.Type,date(l.Start),date(l.End),String(l.State)]))
 }catch(error){if(sequence===v6Sequence)el('scope6').textContent=String(error)}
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
  text.textContent='Worksheet only. No site data was read.'
  return
 }
 if(!capacity.Sources.length||!capacity.Sources.every(fresh)){
  clearCapacity()
  text.textContent='Source data expired. Calculate again for a current estimate.'
  return
 }
 const earliest=Math.min(...capacity.Sources.map(s=>Date.parse(s.Expires)))
 text.textContent='Live estimate for '+capacity.Block+'. Recheck by '+new Date(earliest).toISOString()+'.'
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
 }catch(err){if(version===capacityVersion)el('space-status').textContent=String(err)}
}
