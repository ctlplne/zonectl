// The console against an invented server. It covers what no healthy lab shows:
// answers that are late, lost, refused or no JSON, sessions that end, clocks that
// differ, second clicks and lists of thousands of entries. The browser has no
// network, so this proves nothing about real services.
const {chromium}=require('./playwright-core')
const {readFileSync}=require('node:fs')
const assert=require('node:assert/strict')
const {setTimeout:sleep}=require('node:timers/promises')
const files={'/':['index.html','text/html'],'/style.css':['style.css','text/css'],'/dist/app.js':['app.js','text/javascript']}
const origin='http://localhost:8771' // The page needs the crypto functions of a secure origin.
const policy="default-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'" // as main.go sends it
const hash=n=>String(n).padStart(64,'0')
const at=(seconds=0)=>new Date(Date.now()+seconds*1000).toISOString().slice(0,19)+'Z'
const lost=Symbol('no answer')

const change=(id,state,name='printer-'+id,more={})=>({State:state,Revision:hash(id.replace(/\D/g,'')||1),Plan:{ID:id,Requester:'ann',Reason:'New floor',RetireOn:'2030-01-01',
 Claim:{Address:'192.0.2.'+(50+Number(id.replace(/\D/g,'').slice(-2)||0)),Name:name+'.lab.test.',Device:'02:00:00:00:00:'+id.replace(/\D/g,'').slice(-2).padStart(2,'0'),Owner:'Facilities'},
 Steps:[{Provider:'Kea',Target:'reservation',Before:'absent',After:'present',Recovery:'Remove it'}],...more}})
// server answers like zonectl does. A test replaces single answers.
function server(role,more={}){
 const s={calls:[],date:0,user:{ID:role,Role:role,PlanSource:'',Views:false,Move:false,Networks:false,Signing:false,Tickets:false,Policy:'',Access:false,Identifier:'MAC address',Templates:[],IPv6:false,Validation:false},
  work:[change('dev-1','proposed'),change('dev-2','approved')],
  sites:[{ID:'one',Tenant:'org',Site:'bench',View:'internal',Prefix:'192.0.2.0/24',Zone:'lab.test.',Role:role}],...more}
 const source=(System,location='bench/internal')=>({System,Location:location,Observed:at(-5),Expires:at(3600),Problem:''})
 const inventory=()=>({Snapshot:{Scope:{Tenant:'org',Site:'bench',View:'internal',Prefix:'192.0.2.0/24',Zone:'lab.test.',Reverse:'2.0.192.in-addr.arpa.'},Plan:[{Address:'192.0.2.45',Name:'plotter.lab.test.',Device:'02:00:00:00:00:45',Owner:'Facilities'}],Sources:[source('Kea subnet'),source('Kea leases'),source('PowerDNS lab.test.'),source('PowerDNS 2.0.192.in-addr.arpa.')],Network:{Prefix:'192.0.2.0/24',Leases:[{Device:'02:00:00:00:00:45',Address:'192.0.2.45',End:Math.floor(Date.now()/1000)+3600,State:0}]},Answers:[]},Findings:[],Repairs:[]})
 s.source=source
 s.answers={
  logins:()=>[],sites:()=>s.sites,identity:()=>s.user,inventory,changes:()=>s.work,tickets:()=>[],
  overview:()=>s.sites.map(x=>({...x,Problem:'',Saved:at(-5),Current:true,Devices:1,Held:0,Findings:0,Attention:[],Frozen:'',Next:'Nothing is waiting.'})),
  windows:()=>({Now:at(),Active:null,Freezes:[],Schedules:[]}),recordchanges:()=>({Requests:[],Writes:true,Next:'Nothing is waiting for you.'}),
  history:()=>({exact:'[{"Seq":9007199254740993}]'}),domains:()=>({Checked:null,Stale:false,Domains:[],Alerts:[],Next:'No register is saved.'}),evidence:()=>[],
  approve:body=>{const w=s.work.find(w=>w.Plan.ID===body.ID);assert.equal(body.Revision,w.Revision);w.State='approved';return w},...more.answers}
 return s
}
const refuse=(status,text)=>({status,json:text})
const page502=()=>({status:502,html:'<html><body>Bad Gateway</body></html>'})

async function run(){
 const browser=await chromium.launch({timeout:90000})
 const context=await browser.newContext()
 let passed=0
 // open signs in and waits until the page has drawn everything.
 async function open(s,ready=/findings at last check/){
  const page=await context.newPage(),errors=[]
  page.setDefaultTimeout(15000)
  page.on('pageerror',e=>errors.push(e.message))
  page.on('console',m=>{if(m.text().includes('Content Security Policy'))errors.push(m.text())})
  await page.route('**/*',async route=>{
   const url=new URL(route.request().url()),file=files[url.pathname]
   if(url.origin!==origin)return route.abort()
   if(file)return route.fulfill({body:readFileSync('/tmp/web/'+file[0]),contentType:file[1],headers:{'Content-Security-Policy':policy}})
   const name=url.pathname.replace('/v1/',''),raw=route.request().postData()
   const call={name,site:route.request().headers()['zonectl-site'],token:route.request().headers().authorization,query:url.searchParams}
   try{call.body=raw===null?undefined:JSON.parse(raw)}catch{call.body=raw}
   s.calls.push(call)
   const headers={Date:new Date(Date.now()+s.date*1000).toUTCString()}
   if(!s.answers[name])return route.fulfill({status:404,headers,contentType:'application/json',body:'"Not found."'})
   const out=await s.answers[name](call.body,call)
   if(out===lost)return route.abort()
   if(out?.html)return route.fulfill({status:out.status,headers,contentType:'text/html',body:out.html})
   if(out?.exact)return route.fulfill({headers,contentType:'application/json',body:out.exact})
   return route.fulfill({status:out?.status??200,headers,contentType:'application/json',body:JSON.stringify(out?.status?out.json:out)})
  })
  await page.goto(origin+'/')
  if(ready){
   await page.getByLabel('Access token').fill('secret')
   await page.getByRole('button',{name:'Connect',exact:true}).click()
   await page.locator('#message').filter({hasText:ready}).waitFor()
  }
  return {page,errors,message:t=>page.locator('#message').filter({hasText:t}).waitFor(),count:name=>s.calls.filter(c=>c.name===name).length}
 }
 const test=async(name,s,work,ready)=>{
  const o=await open(s,ready)
  try{await work(o.page,o,s);assert.deepEqual(o.errors,[])}
  catch(e){console.error('FAIL '+name+'\nMessage: '+await o.page.locator('#message').textContent());throw e}
  await o.page.close()
  passed++
  console.log('ok '+name)
 }
 const twice=control=>control.evaluate(b=>{b.click();b.click()})
 try{
  const {connectRole}=require('./desk.cjs')
  const enter=page=>connectRole(page,origin+'/',()=>hash(1))
  await test('an accepted change labels the previous state until the new list arrives',server('approver'),async(page,{message,count},s)=>{
   const title=page.locator('#change-dev-1 > summary')
   await title.click()
   let finish
   const waiting=new Promise(resolve=>{finish=resolve})
   s.answers.changes=()=>waiting
   try{
    await page.getByRole('button',{name:'Approve this revision'}).click()
    await message(/^Approved\./)
    assert.match(await title.innerText(),/proposed/)
    assert.equal(await page.locator('#message').innerText(),'Approved. Provider execution is a separate step.')
    assert.match(await page.locator('#refresh-note').innerText(),/earlier state/)
    assert.equal(count('approve'),1)
   }finally{finish(s.work)}
   await title.filter({hasText:'approved'}).waitFor()
   await message(/^Approved\. Provider execution is a separate step\.$/)
   await page.locator('#refresh-note:empty').waitFor({state:'attached'})
   assert.equal(count('approve'),1)
  })
  await test('history shows a pending read and never restores an older response',server('operator'),async(page,{count},s)=>{
   await page.locator('#change-dev-1 > summary').click()
   const history=page.locator('#history-dev-1')
   const toggle=history.locator('> summary')
   let finish
   const waiting=new Promise(resolve=>{finish=resolve})
   s.answers.evidence=()=>waiting
   try{
    await toggle.click()
    await history.getByText('Loading change history…').waitFor()
    await toggle.click()
    s.answers.evidence=()=>[{Kind:'observation',Actor:'latest',Occurred:at(-1),Body:{}}]
    await toggle.click()
    await history.getByRole('cell',{name:'latest'}).waitFor()
   }finally{finish([{Kind:'observation',Actor:'earlier',Occurred:at(-2),Body:{}}])}
   await page.waitForLoadState('networkidle')
   assert.equal(count('evidence'),2)
   assert.equal(await history.getByRole('cell',{name:'latest'}).count(),1)
   assert.equal(await history.getByRole('cell',{name:'earlier'}).count(),0)
  })
  await test('switching roles waits for a slow page without resubmitting',server('requester'),async(page,{count})=>{
   page.setDefaultTimeout(6000)
   await page.route(origin+'/',async route=>{await sleep(6500);await route.fallback()},{times:1})
   assert.equal(await enter(page),undefined)
   assert.equal(count('sites'),1)
   assert.equal(await page.locator('#workspace').isVisible(),true)
   assert.equal(await page.getByLabel('Access token',{exact:true}).inputValue(),'')
  },false)
  await test('a failed site lookup identifies the step without printing inputs',server('requester',{answers:{sites:()=>refuse(503,'Private server detail')}}),async(page,{count})=>{
   const error=await enter(page)
   assert.match(error,/could not open the workspace/)
   assert.doesNotMatch(error,/Private server detail|[a-f0-9]{64}/)
   assert.equal(count('sites'),1)
   assert.equal(await page.getByLabel('Access token',{exact:true}).inputValue(),'')
  },false)
  await test('role setup and navigation failures are distinct and private',server('requester'),async(page,{count})=>{
   const unavailable=await connectRole(page,origin+'/',()=>{throw Error('Private file detail')})
   assert.match(unavailable,/role file/)
   await page.route(origin+'/',route=>route.abort(),{times:1})
   const broken=await enter(page)
   assert.match(broken,/load the console/)
   assert.doesNotMatch(unavailable+broken,/Private file detail|[a-f0-9]{64}/)
   assert.equal(count('sites'),0)
  },false)

  const client={Device:'02:00:00:00:00:07',Address:'192.0.2.50',Location:'bench/internal',DNS:'192.0.2.10',Domain:'lab.test',Bound:1798268834,Renewed:1798268840,Queried:1798268842,Lifetime:30,Forward:'192.0.2.50',Reverse:'printer-07.lab.test.'}
  const readback={Network:{Reservations:[{Address:client.Address,Device:client.Device},{Address:'192.0.2.46',Device:'other'}],
    Leases:[{Address:client.Address,Device:client.Device,End:1798268892,State:0}]},
   Answers:['authority','resolver'].flatMap(Server=>['A','PTR'].map(Type=>({Server,Type,Status:'NOERROR',TTL:20,
     Name:Type==='A'?client.Reverse:'50.2.0.192.in-addr.arpa.',Values:[Type==='A'?client.Address:client.Reverse],Source:{System:Server,Problem:''}})))}
  const observed=Body=>({Kind:'observation',Actor:'observer',Occurred:at(-5),Body})
  const proof=server('operator',{work:[change('dev-1','on-hold')],answers:{evidence:()=>[
   observed({Issue:'Resolver unavailable',Client:{...client,Renewed:1e23},Readback:{}}),observed({Issue:'',Client:client,Readback:readback})]}})
  await test('history names the client, lease and both DNS paths without opening raw data',proof,async page=>{
   await page.locator('#change-dev-1 > summary').click()
   await page.getByText('View change history and observations').click()
   const table=page.locator('#history-dev-1 table')
   await table.waitFor()
   const rows=await table.locator('tbody tr').allInnerTexts()
   assert.match(rows[0],/Resolver unavailable/)
   assert.doesNotMatch(rows[0],/Invalid Date|undefined|verified/i)
   for(const word of ['bench/internal','Acquired','Renewed','2026-12-26T07:07:20','30 s','192.0.2.10','lab.test','Reservation','Lease','02:00:00:00:00:07','192.0.2.50','printer-07.lab.test.','authority','resolver','PTR','NOERROR'])assert.ok(rows[1].includes(word),word+' missing in '+rows[1])
   assert.doesNotMatch(rows[1],/192\.0\.2\.46/)
   assert.doesNotMatch(await page.locator('body').innerText(),/safeCompare with live systems/)
   assert.equal(await page.locator('#history-dev-1 details').evaluate(el=>el.open),false)
  })

  const held=change('dev-7','on-hold')
  const checkAt='2026-12-26T07:07:30Z'
  const hold={Seq:85,Kind:'hold',Actor:'netops',Occurred:checkAt,Body:{ID:held.Plan.ID,CacheUntil:1798268870}}
  const scope={Tenant:'org',Site:'bench',View:'internal'}
  const lookups=['authority','resolver'].flatMap(System=>['A','PTR'].map(Type=>({
   Name:Type==='A'?held.Plan.Claim.Name:'57.2.0.192.in-addr.arpa.',Type,Server:System+' 192.0.2.10',
   Source:{System,Location:'bench/internal',Observed:'2026-12-26T07:07:28Z',Expires:'2026-12-26T07:07:58Z'},
   Status:System==='authority'?'NXDOMAIN':'NOERROR',
   Values:System==='authority'?null:[Type==='A'?held.Plan.Claim.Address:held.Plan.Claim.Name]
  })))
  const reply={...hold,Seq:86,Kind:'reuse-check',Body:{ID:held.Plan.ID,Snapshot:{Scope:scope,Answers:lookups}}}
  const checkPage=history=>server('operator',{work:[held],answers:{evidence:()=>history,device:()=>({Checked:at(),Complete:true,Expected:false,State:'on-hold',Elsewhere:[]})}})
  await test('a hold distinguishes recorded resolver replies from the deadline',checkPage([hold,reply]),async page=>{
   const panel=page.locator('#change-dev-7')
   await panel.locator(':scope > summary').first().click()
   const answers=panel.locator('.release-dns')
   await answers.waitFor({timeout:4000})
   const text=await answers.innerText()
   for(const part of ['DNS at this release check','2026-12-26T07:07:28Z','authority · A · NXDOMAIN','authority · PTR · NXDOMAIN',
     'resolver · A · NOERROR · 192.0.2.57','resolver · PTR · NOERROR · printer-dev-7.lab.test.'])assert.ok(text.includes(part),part)
   await page.getByRole('button',{name:'Compare with live systems',exact:true}).click()
   await panel.getByText(/does not release/).waitFor()
   assert.doesNotMatch(await panel.innerText(),/Use Check live state and retry/)
  })
  for(const [what,bad] of [
   ['absent',null],['another device',{...reply,Body:{...reply.Body,ID:'dev-8'}}],
   ['wrong view',{...reply,Body:{...reply.Body,Snapshot:{Scope:{...scope,View:'outside'},Answers:lookups}}}],
   ['expired at check',{...reply,Occurred:at(),Body:{...reply.Body,Snapshot:{Scope:scope,Answers:lookups.map(a=>({...a,Source:{...a.Source,Expires:checkAt}}))}}}],
   ['duplicate path',{...reply,Body:{...reply.Body,Snapshot:{Scope:scope,Answers:[...lookups.slice(0,3),lookups[0]]}}}]
  ]){
   const last={...hold,Seq:90}
   await test('no earlier release answers when the last set is '+what,checkPage([hold,reply,last,...(bad?[{...bad,Seq:91}]:[])]),async page=>{
    await page.locator('#change-dev-7 > summary').click()
    const text=await page.locator('#change-dev-7 .release-dns').innerText()
    assert.match(text,/DNS answers unavailable for this release check/)
    assert.doesNotMatch(text,/NOERROR|NXDOMAIN/)
   })
  }

  const counted=server('operator',{work:[change('dev-3','on-hold')]})
  const checked=counted.answers.inventory()
  checked.Checked='2026-12-26T06:53:22Z'
  checked.Findings=[{Source:'Kea',Problem:'Unavailable or expired. ',Action:'Refresh.'},{Source:'DNS',Problem:'No PTR observed',Action:'Compare.'}]
  counted.answers.inventory=()=>checked
  counted.answers.release=()=>({State:'on-hold'})
  await test('the overview dates its saved count and the comparison explains expired readings',counted,async(page,{message})=>{
   assert.match(await page.locator('#estate-sites').textContent(),/Findings when saved/)
   const note=await page.locator('#findings-note').textContent()
   assert.match(note,/2 findings at last check/)
   assert.match(note,/2026-12-26T06:53:22Z/)
   assert.match(note,/1 .*expired/)
   await page.locator('#change-dev-3 > summary').click()
   await page.getByRole('button',{name:'Check and release if safe',exact:true}).click()
   await message(/on-hold.*still held/)
  })

  const slow=server('approver')
  Object.assign(slow.user,{Views:true,Validation:true,Networks:true,IPv6:true,Signing:true,Tickets:true})
  Object.assign(slow.answers,{views:()=>sleep(4000,[{Name:'office',Owner:'late.lab.test.',Expected:'192.0.2.9',Authority:{Values:['192.0.2.9'],TTL:30,Status:'NOERROR',Source:slow.source('authority')},Resolver:{Values:['192.0.2.9'],TTL:30,Status:'NOERROR',Source:slow.source('resolver')},Explanation:'Both agree.'}]),validation:()=>refuse(503,'The resolver is silent.'),networks:()=>refuse(503,'The network plan cannot be read.'),
   dhcp6:()=>page502(),signing:()=>refuse(503,'No name server answered.'),domains:()=>refuse(503,'No domains.'),recordchanges:()=>refuse(503,'No records.'),tickets:()=>refuse(503,'No tickets.')})
  await test('a slow or broken part takes nothing else with it',slow,async(page,{message,count})=>{
   // The list is there although one part still waits for its answer.
   await page.locator('#change-dev-1 > summary').click()
   assert.equal(await page.locator('#message').innerText(),'Loading observations…')
   await page.getByRole('button',{name:'Approve this revision'}).click()
   await message(/^Approved\. Provider execution is a separate step\.$/)
   await page.locator('#change-dev-1 > summary').filter({hasText:'approved'}).waitFor()
   assert.equal(count('approve'),1)
   for(const [id,text] of [['decision','The resolver is silent.'],['networks-next','The network plan cannot be read.'],['signing-next','No name server answered.'],['domains-next','No domains.'],['records-next','No records.']])await page.locator('#'+id).filter({hasText:text}).waitFor()
   assert.match(await page.locator('#scope6').innerText(),/does not understand \(HTTP 502\)/)
   assert.match(await page.locator('#changes-note').innerText(),/tickets cannot be read/)
   // The late part still arrives after the action.
   await page.locator('#viewResults').filter({hasText:'late.lab.test.'}).waitFor()
   await page.locator('#mode').filter({hasText:'Read-only comparison'}).waitFor()
   assert.match(await page.locator('#message').innerText(),/^Approved/)
  },/Loading/)

  const broken=server('approver')
  await test('an action that worked is not reported as failed',broken,async(page,{message},s)=>{
   await page.locator('#change-dev-1 > summary').click()
   s.answers.changes=()=>refuse(503,'The database is away.')
   await page.getByRole('button',{name:'Approve this revision'}).click()
   await message(/^Approved\. .*could not show the new state: The database is away\. Choose Reload\./)
   assert.equal(await page.locator('#message').getAttribute('aria-live'),'assertive')
   s.answers.changes=()=>s.work
   await page.getByRole('button',{name:'Reload'}).click()
   await message(/findings at last check/)
   assert.equal(await page.locator('#message').getAttribute('aria-live'),'polite')
   // A download is what the server sent, to the last digit.
   const [file]=await Promise.all([page.waitForEvent('download'),page.getByRole('button',{name:'Export history'}).click()])
   await message(/Download started for zonectl-history.json/)
   assert.equal(readFileSync(await file.path(),'utf8'),'[{"Seq":9007199254740993}]')
  })

  const refused=server('operator',{answers:{apply:()=>{refused.work[1].State='publishing-A';return refuse(502,'Uncertain A. Check the live state.')}}})
  await test('a refused action shows its reason and the state after it',refused,async(page,{message})=>{
   await page.locator('#change-dev-2 > summary').click()
   await page.getByRole('button',{name:'Apply approved change'}).click()
   await message(/Uncertain A/)
   await page.getByRole('button',{name:'Check live state and retry'}).waitFor()
   assert.match(await page.locator('#message').innerText(),/Uncertain A/)
   // The keyboard stays at the entry although its button is another one now.
   assert.equal(await page.evaluate(()=>document.activeElement.closest('details')?.id),'change-dev-2')
   // The message is in sight wherever the button was.
   await page.getByRole('button',{name:'Check live state and retry'}).scrollIntoViewIfNeeded()
   assert.equal(await page.evaluate(()=>{const r=document.getElementById('message').getBoundingClientRect();return r.top>=0&&r.bottom<=innerHeight}),true)
  })

  await test('an error page of a proxy is named, not parsed',server('operator',{answers:{inventory:page502}}),async(page,{message})=>{
   await message(/does not understand \(HTTP 502\)/)
   assert.equal(await page.locator('#workspace').isVisible(),false)
   assert.equal(await page.locator('#estate-sites tbody tr').count(),1)
  },/HTTP 502/)

  await test('the site opens although the list of all sites cannot be read',server('operator',{answers:{overview:()=>refuse(503,'No overview.')}}),async page=>{
   assert.match(await page.locator('#estate-status').innerText(),/No overview/)
   assert.equal(await page.locator('#proposals > details').count(),2)
  })

  await test('a wrong token gives the reason of the server',server('operator',{answers:{sites:()=>refuse(401,'Sign in with a valid token.')}}),async page=>{
   assert.equal(await page.getByLabel('Access token').isVisible(),true)
   assert.equal(await page.locator('#disconnect').isVisible(),false)
  },/^Sign in with a valid token\.$/)

  const early=server('operator')
  early.answers.overview=async()=>{await sleep(800);for(const name of Object.keys(early.answers))early.answers[name]=()=>refuse(401,'Sign in with a valid token.');return refuse(401,'Sign in with a valid token.')}
  await test('a session that ends while the page loads gives the right reason',early,async page=>{
   await page.waitForTimeout(700)
   assert.equal(await page.locator('#message').innerText(),'Your session has ended. Sign in again.')
   assert.equal(early.calls.some(c=>c.token==='Bearer '&&!['logins'].includes(c.name)),false)
   assert.equal(await page.locator('#workspace').isVisible(),false)
  },/session has ended/)

  const ended=server('approver')
  await test('the end of a session takes its data away',ended,async(page,{message},s)=>{
   await page.getByLabel('Name, IP, prefix, MAC, owner, change ID or #tag').fill('plotter')
   await page.locator('#change-dev-1 > summary').click()
   for(const name of Object.keys(s.answers))s.answers[name]=()=>refuse(401,'Sign in with a valid token.')
   await page.getByRole('button',{name:'Approve this revision'}).click()
   await message(/^Your session has ended\. Sign in again\.$/)
   assert.equal(await page.locator('#workspace').isVisible(),false)
   assert.equal(await page.locator('#estate').isVisible(),false)
   assert.equal(await page.getByLabel('Access token').isVisible(),true)
   assert.doesNotMatch(await page.locator('body').evaluate(b=>b.textContent+[...b.querySelectorAll('input')].map(x=>x.value).join()),/plotter|printer|192\.0\.2\.[45]|Signed in|bench/)
  })

  const freeze={calls:0},eager=server('operator',{answers:{
   freeze:body=>{freeze.calls++;freeze.ids=[...(freeze.ids??[]),body.ID];return freeze.calls===1?lost:body},
   request:()=>refuse(409,'No address is free.'),schedule:()=>sleep(300,{}),
   refresh:()=>sleep(300,eager.answers.inventory()),delegation:()=>sleep(300,eager.answers.domains())}})
  await test('a second click asks for nothing, and a lost answer is repeated under the same ID',eager,async(page,{message,count})=>{
   await page.getByText('Freeze changes',{exact:true}).click()
   await page.getByLabel('From (UTC)').fill('2030-01-01T10:00Z')
   await page.getByLabel('Until (UTC)').fill('2030-01-01T11:00Z')
   await page.getByLabel('Reason for the freeze').fill('Year end')
   const go=page.getByRole('button',{name:'Freeze new changes'})
   await twice(go)
   await message(/did not answer\. .*look at its state before you send it again/)
   assert.equal(freeze.calls,1)
   await go.click()
   await message(/Freeze recorded/)
   assert.deepEqual([freeze.ids.length,new Set(freeze.ids).size],[2,1])
   assert.equal(await page.getByLabel('Reason for the freeze').inputValue(),'')
   await page.locator('#change-dev-2 > summary').click()
   await page.getByLabel('Start (UTC)').fill('2030-01-01T10:00Z')
   await page.getByLabel('Latest finish (UTC)').fill('2030-01-01T11:00Z')
   await twice(page.getByRole('button',{name:'Schedule this change'}))
   await message(/^Scheduled/)
   assert.equal(count('schedule'),1)
   await page.locator('#csv').setInputFiles({name:'plan.csv',mimeType:'text/csv',buffer:Buffer.from('name\n')})
   await twice(page.getByRole('button',{name:'Save observations'}))
   await message(/^Observations saved/)
   assert.equal(count('refresh'),1)
   await twice(page.getByRole('button',{name:'Check delegation now'}))
   await message(/nothing to check/)
   assert.equal(count('delegation'),1)
   // An empty file is a mistake of the person, not a request.
   await page.getByLabel('Domain register').setInputFiles({name:'empty.csv',mimeType:'text/csv',buffer:Buffer.from('\n')})
   await page.getByRole('button',{name:'Save this register'}).click()
   await message(/empty\.csv is empty/)
   assert.equal(count('register'),0)
  })

  const race=server('requester')
  Object.assign(race.answers,{bulk:body=>({Batch:body.Batch,Revision:hash(1),Next:'Waiting for approval.',Counts:{},Rows:[1,2].map(i=>({ID:'x'+i,Name:'lamp-'+i,Device:'02:00:00:00:00:0'+i,Address:'192.0.2.'+(i===2&&body.Action==='submit'?77:60+i),State:'',Revision:'',Problem:''}))})})
  await test('a batch says when it got other addresses than the preview showed',race,async(page,{message})=>{
   await page.getByText('Request several devices',{exact:true}).click()
   await page.getByLabel('Device list').setInputFiles({name:'two.csv',mimeType:'text/csv',buffer:Buffer.from('name\nlamp-1\nlamp-2\n')})
   await page.getByRole('button',{name:'Preview these devices'}).click()
   await page.locator('#bulk-rows').filter({hasText:'192.0.2.62'}).waitFor()
   await page.getByRole('button',{name:'Submit all of them'}).click()
   await message(/^2 devices requested as batch-[0-9a-f]{8}\. 1 device got another address than in the preview/)
   assert.match(await page.locator('#bulk-rows').innerText(),/192\.0\.2\.77/)
  })

  const rows=n=>[1,2,3].slice(0,n).map(i=>change('batch-0a-00'+i,'proposed','lamp-'+i))
  const batch=server('approver',{work:rows(3)})
  Object.assign(batch.answers,{bulk:body=>{
   const list=batch.other??batch.work
   if(body.Action==='approve')for(const w of batch.work)w.State='approved'
   return {Batch:body.Batch,Revision:hash(9),Next:'An operator applies the batch.',Counts:{},Rows:list.map(w=>({ID:w.Plan.ID,Name:w.Plan.Claim.Name,Device:w.Plan.Claim.Device,Address:w.Plan.Claim.Address,State:w.State,Revision:w.Revision,Problem:''}))}
  }})
  await test('a batch shows every device and is approved only as shown',batch,async(page,{message},s)=>{
   const all=page.locator('#batches > details')
   assert.equal(await all.locator('tbody tr').count(),3)
   assert.match(await all.innerText(),/lamp-2\.lab\.test\.\s+02:00:00:00:00:02[\s\S]*Facilities\s+New floor[\s\S]*2030-01-01/)
   // Someone put another device behind the same name and address meanwhile.
   s.other=structuredClone(s.work)
   s.other[1].Revision=hash(77)
   await page.getByRole('button',{name:'Approve all of batch-0a'}).click()
   await message(/has changed since the page showed it/)
   assert.equal(s.calls.some(c=>c.name==='bulk'&&c.body.Action==='approve'),false)
   s.other=undefined
   await page.getByRole('button',{name:'Approve all of batch-0a'}).click()
   await message(/An operator applies the batch/)
   assert.equal(await page.getByRole('button',{name:'Approve all of batch-0a'}).count(),0)
  })

  const two=server('requester',{sites:['bench','annex'].map((Site,i)=>({ID:['one','two'][i],Tenant:'org',Site,View:'internal',Prefix:'192.0.'+(2+i)+'.0/24',Zone:'lab.test.',Role:'requester'}))})
  Object.assign(two.answers,{
   inventory:async(_,c)=>{if(c.site!=='two'&&two.slow)await sleep(6000);return server('requester').answers.inventory()},
   changes:(_,c)=>c.site==='two'?[]:two.work,search:async()=>{await sleep(1500);return {Current:true,Checked:at(),Sources:[],Matches:1,Entries:[{Address:'192.0.2.45',Name:'late.lab.test.',Device:'',Owner:'',Kind:'Plan',Detail:'',Matched:true}]}},
   windows:(_,c)=>({Now:at(),Active:null,Freezes:c.site==='two'?[]:[{ID:'f',Reason:'Only at bench',By:'ann',From:at(-60),Until:at(3600)}],Schedules:[]}),
   identity:async(_,c)=>{if(c.site==='two')await sleep(1200);return c.site==='two'?{...two.user,Role:'observer'}:{...two.user,Validation:true}},
   validation:async()=>{if(two.late)await sleep(2500);return {Ready:true,Source:two.source('validator','late-proof')}},
   bulk:body=>({Batch:body.Batch,Revision:hash(1),Next:'Nothing is claimed yet.',Counts:{},Rows:[{ID:'x',Name:'secret-lamp',Device:'02:00:00:00:00:09',Address:'192.0.2.60',State:'',Problem:''}]})})
  await test('another site starts with nothing of the site before',two,async(page,{message},s)=>{
   await page.getByText('Request several devices',{exact:true}).click()
   await page.getByLabel('Device list').setInputFiles({name:'many.csv',mimeType:'text/csv',buffer:Buffer.from('name,device\nsecret-lamp,1\n')})
   await page.getByRole('button',{name:'Preview these devices'}).click()
   await page.locator('#bulk-rows').filter({hasText:'secret-lamp'}).waitFor()
   assert.equal(await page.locator('#bulk-submit').isVisible(),true)
   await page.getByText('Only at bench').first().waitFor()
   await page.getByLabel('Name, IP, prefix, MAC, owner, change ID or #tag').fill('late')
   await page.getByRole('button',{name:'Search inventory'}).click()
   s.late=true
   await page.getByRole('button',{name:'Reload'}).click()
   await message(/Loading/)
   await page.waitForTimeout(500)
   await page.getByLabel('Site',{exact:true}).selectOption('two')
   // Nothing that belongs to the role at the first site shows while this loads.
   await page.locator('#workspace').waitFor()
   assert.deepEqual([await page.locator('#bulk-panel').isVisible(),await page.locator('#request-panel').isVisible(),await page.locator('#observer').isVisible()],[false,false,false])
   await message(/findings at last check/)
   assert.equal(await page.locator('#observer').isVisible(),true)
   await page.waitForTimeout(2500)
   assert.equal(await page.locator('#bulk-submit').isVisible(),false)
   assert.equal(await page.locator('#bulk-csv').inputValue(),'')
   assert.doesNotMatch(await page.locator('#workspace').evaluate(x=>x.textContent),/secret-lamp|late-proof|late\.lab|Only at bench|printer/)
   assert.match(await page.locator('#message').innerText(),/findings at last check/)
   assert.equal(s.calls.at(-1).site,'two')
   // What still runs for the first site blocks no button of the second.
   await page.getByLabel('Site',{exact:true}).selectOption('one')
   await message(/findings at last check/)
   s.slow=true
   await page.getByRole('button',{name:'Reload'}).click()
   await message(/Loading/)
   await page.getByLabel('Site',{exact:true}).selectOption('two')
   await message(/findings at last check/)
   const before=s.calls.filter(c=>c.name==='inventory').length
   await page.getByRole('button',{name:'Reload'}).click()
   await message(/findings at last check/)
   assert.equal(s.calls.filter(c=>c.name==='inventory').length,before+1)
  })

  const quick=server('requester',{sites:two.sites})
  Object.assign(quick.answers,{overview:async()=>{await sleep(1200);return quick.sites.map(x=>({...x,Problem:'',Saved:at(-5),Current:true,Devices:1,Held:0,Findings:0,Attention:[],Frozen:'',Next:'Nothing is waiting.'}))},
   inventory:(_,c)=>{const r=server('requester').answers.inventory();r.Snapshot.Scope.Site=c.site==='two'?'annex':'bench';return r}})
  await test('a site that is chosen while everything still loads gets its data and the overview',quick,async(page,{message},s)=>{
   await page.getByLabel('Site',{exact:true}).selectOption('two')
   await message(/findings at last check/)
   assert.match(await page.locator('#scope').innerText(),/annex/)
   assert.equal(await page.locator('#estate-sites tbody tr').count(),2)
   assert.equal(s.calls.findLast(c=>c.name==='inventory').site,'two')
  },/Loading/)

  const typing=server('approver',{work:[change('dev-1','proposed'),change('dev-2','proposed')],answers:{evidence:()=>[{Kind:'proposed',Actor:'ann',Occurred:at(-60),Body:{}}]}})
  await test('typed text, the cursor and opened parts survive a new list',typing,async(page,o,s)=>{
   await page.locator('#change-dev-1 > summary').click()
   await page.locator('#change-dev-2 > summary').click()
   const reason=page.locator('#change-dev-2').getByLabel('Reason to reject')
   await page.locator('#change-dev-2').getByText('View change history and observations').click()
   await page.locator('#history-dev-2').getByRole('cell',{name:'Requested'}).waitFor()
   await page.getByLabel('Name, IP, prefix, MAC, owner, change ID or #tag').fill('printer')
   await page.getByText('Plan address space',{exact:true}).click()
   await page.getByLabel('Address block',{exact:true}).fill('192.0.2.0/25')
   // The new list comes while this person is typing.
   let release
   const arrives=new Promise(done=>{release=done})
   s.answers.changes=()=>arrives.then(()=>s.work)
   await page.locator('#change-dev-1').getByRole('button',{name:'Approve this revision'}).click()
   await reason.evaluate(x=>{x.dataset.first='yes'})
   await reason.pressSequentially('Wrong floor')
   assert.equal(await reason.getAttribute('data-first'),'yes')
   release()
   await page.locator('#change-dev-1 > summary').filter({hasText:'approved'}).waitFor()
   assert.equal(await reason.getAttribute('data-first'),null)
   assert.equal(await reason.inputValue(),'Wrong floor')
   assert.equal(await reason.evaluate(x=>x===document.activeElement),true)
   await page.locator('#history-dev-2[open]').getByRole('cell',{name:'Requested'}).waitFor()
   assert.equal(await page.getByLabel('Name, IP, prefix, MAC, owner, change ID or #tag').inputValue(),'printer')
   assert.equal(await page.getByLabel('Address block',{exact:true}).inputValue(),'192.0.2.0/25')
  })

  // This computer is three hours ahead, so by its own clock everything expired.
  await test('the clock of the server counts, not the one of this computer',server('operator',{date:-3*3600,answers:{inventory:()=>{
   const s=server('operator').answers.inventory(),shift=t=>new Date(Date.parse(t)-3*3600e3).toISOString().slice(0,19)+'Z'
   for(const x of s.Snapshot.Sources){x.Observed=shift(x.Observed);x.Expires=shift(x.Expires)}
   return s
  }}}),async page=>{
   assert.equal(await page.locator('#sources .bad').count(),0)
   assert.match(await page.locator('#assignments').innerText(),/02:00:00:00:00:45\s+Active/)
  })

  const stale=server('operator')
  const seen=stale.answers.inventory
  stale.answers.inventory=()=>{const s=seen();s.Snapshot.Sources[1].Expires=at(4);s.Findings=[{Source:'Kea',Problem:'Reservation differs at 192.0.2.46',Action:'Check.'}];return s}
  await test('a lease is unconfirmed as soon as its source has expired',stale,async page=>{
   assert.doesNotMatch(await page.locator('#assignments').innerText(),/Unconfirmed/)
   await page.locator('#assignments').filter({hasText:'Unconfirmed · Active'}).waitFor()
   assert.match(await page.locator('#assignments').innerText(),/Lease status unknown/)
   assert.equal(await page.locator('#sources .bad').count(),1)
   assert.match(await page.locator('#findings').innerText(),/Unconfirmed · Reservation differs/)
  },/1 finding at last check/)

  const historical=server('operator')
  const saved=historical.answers.inventory()
  saved.Snapshot.Sources[1].Expires=at(-1)
  const end=Math.floor(Date.now()/1000)-60
  saved.Snapshot.Network.Leases[0].End=end
  historical.answers.inventory=()=>saved
  await test('a saved end time cannot establish that a lease expired',historical,async page=>{
   const rows=await page.locator('#assignments').innerText()
   assert.match(rows,/Lease status unknown/)
   assert.ok(rows.includes('Last recorded end '+new Date(end*1000).toISOString()))
   assert.doesNotMatch(rows,/Expired|No lease observed/)
  })

  const undated=server('operator')
  const prior=undated.answers.inventory()
  prior.Snapshot.Sources[1].Observed='0001-01-01T00:00:00Z'
  undated.answers.inventory=()=>prior
  await test('a future expiry cannot confirm a lease without an observation time',undated,async page=>{
   assert.match(await page.locator('#assignments').innerText(),/Unconfirmed · Active/)
   assert.match(await page.locator('#sources .bad').innerText(),/Kea leases/)
  })

  const past=server('operator')
  const old=past.answers.inventory()
  old.Snapshot.Sources[1].Expires=at(-1)
  old.Snapshot.Network.Leases=[]
  old.Findings=[{Source:'Kea',Problem:'No current lease observed',Action:'Check connectivity.'},
               {Source:'PowerDNS',Problem:'A differs: 192.0.2.46',Action:'Compare.'}]
  old.Snapshot.Sources[2].Expires=at(-1)
  past.answers.inventory=()=>old
  await test('expired comparisons do not establish the absence of a lease',past,async page=>{
   assert.match(await page.locator('#assignments').innerText(),/Lease status unknown/)
   const rows=await page.locator('#findings').innerText()
   assert.match(rows,/Lease status unknown/)
   assert.doesNotMatch(rows,/No current lease observed/)
   assert.match(rows,/Unconfirmed · A differs/)
   assert.match(await page.locator('#findings-note').innerText(),/Refresh.*before acting/)
  })

  const many=server('operator',{work:[...Array.from({length:3000},(_,i)=>change('old-'+String(i).padStart(4,'0'),'retired')),change('dev-2','approved')]})
  Object.assign(many.answers,{
   windows:()=>({Now:at(),Active:null,Freezes:Array.from({length:30},(_,i)=>({ID:'f'+i,Reason:'Past',By:'ann',From:at(-7200),Until:at(3600),LiftedBy:'ben',LiftedCause:'Over'})),
    Schedules:[{ID:'dev-9',Revision:hash(9),By:'ann',Start:at(60),Until:at(3600),State:'waiting',Attempts:0},...Array.from({length:40},(_,i)=>({ID:'old-'+i,Revision:hash(i),By:'ann',Start:at(-3600),Until:at(-60),State:'done',Attempts:1}))]}),
   search:()=>({Current:true,Checked:at(),Sources:[],Matches:1200,Entries:Array.from({length:1200},(_,i)=>({Address:'192.0.2.61',Name:'old-'+i+'.lab.test.',Device:'',Owner:'',Kind:'Change',Detail:'retired',Matched:true,ChangeID:'old-'+String(i+1301).padStart(4,'0')}))})})
  await test('long lists are cut, say so, and still show everything on request',many,async page=>{
   const list=page.locator('#proposals > details')
   assert.equal(await list.count(),101)
   assert.match(await page.locator('#changes-note').innerText(),/^100 of 3000 finished changes are listed\. Search for a device/)
   assert.match(await list.first().innerText(),/approved/)
   assert.equal(await page.locator('#proposals table').count(),0)
   await page.getByRole('button',{name:'Show 100 more of 3000 finished changes'}).click()
   assert.equal(await list.count(),201)
   assert.match(await page.locator('#schedule-list').innerText(),/dev-9[\s\S]*waiting/)
   assert.equal(await page.locator('#schedule-list tbody tr').count(),21)
   assert.equal(await page.locator('#windows-note').innerText(),'Not shown here: 10 earlier freezes and 20 earlier schedules. The exported history has them all.')
   await page.getByLabel('Name, IP, prefix, MAC, owner, change ID or #tag').fill('old')
   await page.getByRole('button',{name:'Search inventory'}).click()
   await page.locator('#results tbody tr').first().waitFor()
   assert.equal(await page.locator('#results tbody tr').count(),500)
   await page.getByRole('button',{name:'Show 500 more of 1200'}).click()
   await page.getByRole('button',{name:'Show 200 more of 1200'}).click()
   assert.equal(await page.locator('#results tbody tr').count(),1200)
   await page.getByRole('link',{name:'Review change old-2500'}).click()
   await page.locator('#change-old-2500[open] table').waitFor()
   assert.equal(await page.evaluate(()=>document.activeElement.closest('details')?.id),'change-old-2500')
  })

  const keys=server('approver')
  keys.user.Signing=true
  const key={ID:'key-1',Revision:hash(1),Zone:'lab.test.',Kind:'sign',Reason:'Now',State:'proposed',Step:'',Requester:'ann',Approver:'',Proposed:at(),Old:[],May:['approve'],Next:{Do:'',Text:'Approve it.',Parent:null,Needs:false},Sheet:''}
  let looks=0
  keys.answers.signing=async body=>{
   if(body)return {...key,State:'approved',May:[],Next:{...key.Next,Text:'Add the DS record.'}}
   if(looks++)await sleep(6000)
   return {Checked:at(),Zones:[],Changes:[key],Next:'Waiting.'}
  }
  await test('a key change is confirmed at once, although every server is asked again',keys,async(page,{message})=>{
   await page.getByRole('button',{name:'Approve this key change'}).click()
   const begun=Date.now()
   await message(/^key-1 · approved\. Add the DS record\.$/)
   assert.ok(Date.now()-begun<4000)
   assert.match(await page.locator('#signing-next').innerText(),/Asking every name server/)
  })

  const linked=server('approver')
  Object.assign(linked.user,{Tickets:true,Networks:true})
  Object.assign(linked.answers,{tickets:()=>sleep(1500,['dev-1','record/rec-1','net/net-1'].map((Change,i)=>({Change,Key:'NET-'+(i+1),Link:'https://desk.example/browse/NET-'+(i+1)}))),
   recordchanges:()=>({Writes:true,Next:'Waiting.',Requests:[{ID:'rec-1',Revision:hash(1),Reason:'Alias',State:'proposed',Requester:'ann',Approver:'',Proposed:at(),Sets:[{Zone:'lab.test.',Name:'www.lab.test.',Type:'CNAME',After:{TTL:60,Values:['a.lab.test.']}}],Notes:[],Views:[],May:['approve'],Next:'Approve it.',Answers:[]}]}),
   networks:()=>({Entries:[],Findings:[],Next:'Waiting.',Requests:[{ID:'net-1',Revision:hash(1),Reason:'More room',State:'proposed',Requester:'ann',Decider:'',Proposed:at(),Answer:'',Summary:['Add one'],Rows:[],Notes:[],Current:true,May:['approve']}]})})
  await test('every list links its tickets, also if these come late',linked,async page=>{
   await page.locator('#change-dev-1 > summary').click()
   for(const [place,key] of [['#proposals','NET-1'],['#records-requests','NET-2'],['#networks-requests','NET-3']])assert.equal(await page.locator(place).getByRole('link',{name:'Ticket '+key,exact:true}).getAttribute('href'),'https://desk.example/browse/'+key)
  })

  const settings=server('requester')
  Object.assign(settings.user,{Access:true,Forwarding:true,DHCP:true,Zones:['example.com.','example.net.']})
  settings.answers.records=body=>body?{ID:'',Revision:'',Reason:'',State:'preview',Requester:'ann',Approver:'',Proposed:at(),Sets:[{Zone:'dhcp.',Name:'pool.dhcp.',Type:'DHCP',Before:{TTL:0,Values:['a']},After:{TTL:0,Values:['b']}}],Notes:['A note.'],Views:['One device has an address that leaves the pools now.'],May:[],Next:'',Answers:[]}
   :{Checked:at(),Zones:[],Total:9,Matches:3,Problems:['Settings of type FORWARD could not be read. The resolver is silent.'],Sets:[['pool.dhcp.','DHCP','pool','192.0.2.100 - 192.0.2.149',false],['lease-time.dhcp.','DHCP','lease-time','3600',true],['resolver.','ACCESS','resolver','192.0.2.0/24',false]].map(([Name,Type,Shown,value,General])=>({Zone:'',Name,Type,Shown,TTL:0,Values:[value],Keeper:'',General}))}
  await test('settings of servers have no lifetime and change from the list',settings,async(page,{message},s)=>{
   await page.getByRole('button',{name:'Show DHCP settings',exact:true}).click()
   await page.locator('#records-status').filter({hasText:'Settings of type FORWARD could not be read. The resolver is silent.'}).waitFor()
   assert.equal(s.calls.filter(c=>c.name==='records').at(-1).query.get('q'),'DHCP')
   const list=await page.locator('#records-list').innerText()
   assert.match(list,/lease-time\s+DHCP\s+3600\s+General settings of the DHCP server/)
   assert.doesNotMatch(list,/0 s|dhcp\./)
   for(const [button,name] of [['Change resolver ACCESS','resolver'],['Change pool DHCP','pool']]){
    await page.getByRole('button',{name:button,exact:true}).click()
    // The browser itself must accept what the button filled in.
    assert.deepEqual(await page.evaluate(()=>{const f=document.getElementById('records-change');return [f.checkValidity(),f.elements.namedItem('name').value,f.elements.namedItem('ttl').value]}),[true,name,''])
   }
   await page.getByRole('button',{name:'Check this record change',exact:true}).click()
   await message(/This is what would change/)
   assert.match(await page.locator('#records-preview').innerText(),/One device has an address that leaves the pools now\.\s+Record\s+Now\s+After the change\s+pool\s+DHCP\s+a\s+b/)
   assert.equal(s.calls.filter(c=>c.name==='records').at(-1).body.Rows,'action,name,type,ttl,value\n"set","pool","DHCP","","192.0.2.100 - 192.0.2.149"')
   assert.match(await page.locator('#records-hint').innerText(),/looks after example\.com\., example\.net\.\. Write names there in full, such as www\.example\.com\.[\s\S]*the type ACCESS[\s\S]*the type FORWARD[\s\S]*the DHCP settings/)
  })

  for(const updates of [false,true]){
   const pair=server('requester'),alone=pair.answers.inventory
   pair.answers.inventory=()=>{
    const out=alone(),ha=(Member,Partner,Role,Serves)=>({Member,Partner,Mode:'hot-standby',Role,State:'hot-standby',LastState:'ready',InTouch:true,Serves})
    const network={...out.Snapshot.Network,HA:ha('kea1','kea2','primary',['kea1'])}
    out.Snapshot.Network=network
    out.Snapshot.Peer={...(updates?{Updates:true}:{}),Source:pair.source('Kea peer'),Network:{...network,HA:ha('kea2','kea1','standby',[])}}
    return out
   }
   await test(updates?'two DHCP servers that change together take requests':'two DHCP servers that are only read take no requests',pair,async page=>{
    assert.match(await page.locator('#pair-status').innerText(),/Both servers have the same settings/)
    assert.match(await page.locator('#pair-members').innerText(),/kea1\s+primary\s+hot-standby\s+ready\s+kea1\s+\d+\s+kea2\s+standby\s+hot-standby\s+ready\s+Nobody/)
    assert.match(await page.locator('#pair-changes').innerText(),updates?/While one of them takes it, the other one answers all devices/:/zonectl only reads these two servers/)
    assert.equal(await page.locator('#request-panel').isVisible(),updates)
   })
  }

  const leaves=change('dev-3','on-hold')
  Object.assign(leaves.Plan,{Reason:'Moved out',Retirement:{}})
  const heldAt=at(-50)
  const told=server('approver',{work:[change('dev-1','proposed'),change('dev-2','approved'),leaves],answers:{
   evidence:()=>[{Kind:'retirement-readback',Actor:'ann',Occurred:at(-60),Body:{}},{Kind:'hold',Actor:'ann',Occurred:heldAt,Body:{Reasons:['Wait for the lease.','A cache remembers it.'],Notes:['The device is on.'],LeaseUntil:0,CacheUntil:0,HoldUntil:0}}],
   explain:(_,{query})=>({Name:query.get('name'),Type:query.get('type'),Result:'Known.',Checked:at(),Steps:[]})}})
  // The invented plan has the plotter only.
  const beside=server('operator',{work:[change('dev-1','verified'),change('dev-2','proposed'),change('dev-3','retired')]})
  await test('devices that zonectl published stand below a plan that does not name them',beside,async(page,_,s)=>{
   await page.locator('#published').getByText('zonectl looks after one more device that this plan does not name').waitFor()
   assert.deepEqual(await page.locator('#published li').allInnerTexts(),['printer-dev-1.lab.test. · 192.0.2.51 · verified'])
   const plan=s.answers.inventory()
   plan.Snapshot.Plan.push({...s.work[0].Plan.Claim})
   s.answers.inventory=()=>plan
   await page.getByRole('button',{name:'Reload',exact:true}).click()
   await page.locator('#published li').waitFor({state:'detached'})
  })

  await test('the words fit the state of a change, and a device leaves the chosen record type alone',told,async(page,_,s)=>{
   for(const id of [1,2,3])await page.locator('#change-dev-'+id+' > summary').click()
   await page.locator('#change-dev-1').getByRole('button',{name:'Reject this request',exact:true}).waitFor()
   await page.locator('#change-dev-2').getByRole('button',{name:'Cancel this approved request',exact:true}).waitFor()
   await page.locator('#change-dev-3').getByText('Reason for the retirement: Moved out').waitFor()
   await page.locator('#change-dev-3').getByText('Release checked '+heldAt,{exact:true}).waitFor()
   assert.match(await page.locator('#change-dev-3').innerText(),/Lease expiry not recorded · Cache deadline not recorded · Earliest release not recorded/)
   await page.locator('#change-dev-3').getByText('View change history and observations').click()
   for(const name of ['Read both services again','Checked for safe release','Wait for the lease. A cache remembers it. The device is on'])await page.locator('#history-dev-3').getByRole('cell',{name,exact:true}).waitFor()
   for(const name of ['02:00:00:00:00:45','plotter.lab.test']){
    await page.getByLabel('Name to explain',{exact:true}).fill(name)
    await page.getByRole('button',{name:'Explain this name',exact:true}).click()
    await page.locator('#explain-result').filter({hasText:name}).waitFor()
   }
   assert.deepEqual(s.calls.filter(c=>c.name==='explain').map(c=>c.query.get('type')),['DHCP','A'])
  })

  const wide=server('approver')
  Object.assign(wide.user,{Networks:true,IPv6:true,Signing:true,Views:true,Validation:true,Templates:[{Name:'Printer',Owner:'Facilities',Reason:'New',Days:30}]})
  Object.assign(wide.answers,{networks:()=>({Entries:[{Domain:'office',Prefix:'198.18.0.0/16',Kind:'network',Name:'N'.repeat(300),Owner:'Net',Depth:0,Percent:0,Hosts:'65534',Ask:true,Sites:[]}],Requests:[],Findings:[],Next:'Nothing waits.'}),
   evidence:()=>[{Kind:'proposed',Actor:'ann#'+'f'.repeat(16),Occurred:at(-60),Body:{Reason:'A long reason '.repeat(20)}}],views:()=>[],validation:()=>({Ready:true,Source:wide.source('validator')}),dhcp6:()=>({Scope:{Subnet:'2001:db8::/64',Delegation:'2001:db8:1::/48',DelegatedBits:64},Source:wide.source('Kea6'),Leases:[],Delegations:{Total:'65536',Active:0,Other:0}}),signing:()=>({Checked:at(),Zones:[],Changes:[],Next:'Nothing waits.'})})
  await test('names, order of headings, narrow screens and dark mode',wide,async page=>{
   await page.locator('#change-dev-1 > summary').click()
   await page.locator('#change-dev-1').getByRole('button',{name:'Approve this revision'}).waitFor()
   const found=await page.evaluate(()=>{
    const name=x=>x.getAttribute('aria-label')||x.textContent?.trim()||x.labels?.[0]?.textContent?.trim()
    const controls=[...document.querySelectorAll('button,input,select,textarea')],visible=x=>x.checkVisibility()
    const same=controls.filter(x=>x.tagName==='BUTTON'&&visible(x)).map(x=>name(x)+'|'+(x.getAttribute('aria-describedby')??''))
    const heads=[...document.querySelectorAll('h1,h2,h3')].filter(visible).map(x=>Number(x.tagName[1]))
    return {unnamed:controls.filter(x=>!name(x)).map(x=>x.outerHTML),twice:same.filter((x,i)=>same.indexOf(x)!==i),one:heads.filter(x=>x===1).length,jump:heads.some((x,i)=>i&&x>heads[i-1]+1),
     lost:[...document.querySelectorAll('[aria-describedby]')].filter(x=>!document.getElementById(x.getAttribute('aria-describedby'))).length}
   })
   assert.deepEqual(found,{unnamed:[],twice:[],one:1,jump:false,lost:0})
   for(const colorScheme of ['light','dark']){
    await page.emulateMedia({colorScheme})
    // Text against the nearest background, as WCAG measures it.
    const low=await page.evaluate(()=>{
     const rgb=c=>c.match(/[\d.]+/g).map(Number),lum=c=>{const v=rgb(c).slice(0,3).map(x=>x/255).map(x=>x<=.03928?x/12.92:((x+.055)/1.055)**2.4);return .2126*v[0]+.7152*v[1]+.0722*v[2]}
     const back=x=>{for(let e=x;e;e=e.parentElement){const c=getComputedStyle(e).backgroundColor;if((rgb(c)[3]??1)>0)return c}return 'rgb(255,255,255)'}
     return [...document.querySelectorAll('body *')].filter(x=>x.checkVisibility()&&[...x.childNodes].some(n=>n.nodeType===3&&n.textContent.trim())&&!x.disabled).map(x=>{const a=lum(getComputedStyle(x).color),b=lum(back(x));return [(Math.max(a,b)+.05)/(Math.min(a,b)+.05),x.tagName+' '+x.textContent.slice(0,40)]}).filter(([c])=>c<4.5)
    })
    assert.deepEqual(low,[],colorScheme)
   }
   await page.setViewportSize({width:360,height:740})
   await page.locator('#change-dev-1').getByText('View change history and observations').click()
   await page.locator('#history-dev-1').getByRole('cell',{name:'Requested'}).waitFor()
   await page.waitForTimeout(200)
   // A place for messages must exist for a screen reader before it says something.
   assert.equal(await page.evaluate(()=>{const m=document.getElementById('message');m.replaceChildren();const there=m.checkVisibility();return there}),true)
   assert.ok(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth),'the page itself scrolls sideways')
   const table=page.locator('#networks-list')
   assert.deepEqual(await table.evaluate(x=>[x.scrollWidth>x.clientWidth,x.tabIndex,x.getAttribute('role')]),[true,0,'group'])
   if(process.argv[2])for(const [name,colorScheme,width] of [['light','light',1200],['dark','dark',1200],['narrow','dark',390]]){
    await page.setViewportSize({width,height:900})
    await page.emulateMedia({colorScheme})
    await page.screenshot({path:process.argv[2]+'/'+name+'.png',fullPage:true})
   }
  })
  console.log('PASS Chromium '+browser.version()+' '+passed+' tests of the console with an invented server')
 }finally{await browser.close()}
}
run().catch(e=>{console.error(e);process.exit(1)})
