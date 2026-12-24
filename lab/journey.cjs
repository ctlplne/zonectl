const {chromium}=require('./playwright-core')
const {readFileSync,writeFileSync}=require('node:fs')
const assert=require('node:assert/strict')
const phase=process.argv[2]
const start=Date.now()
const stamp=s=>console.log(phase,s,Date.now()-start,'ms from phase start')
async function run(){
 const browser=await chromium.launch({timeout:90000})
 try{
  const page=await browser.newPage()
  const errors=[]
  page.on('pageerror',e=>errors.push(e.message))
  page.setDefaultTimeout(25000)
  const button=name=>page.getByRole('button',{name,exact:true})
  const msg=async pattern=>{
    await page.getByRole('status').filter({hasText:pattern}).waitFor({state:'visible'})
  }
  async function login(who){
   await page.goto('http://127.0.0.1:8771/')
   await page.getByLabel('Access token').fill(readFileSync('/tmp/'+who,'utf8').trim())
   await button('Connect').click()
   await msg(/findings at last check|No plan yet/)
  }
  async function expand(num,state){
   const name='printer-'+num+'.lab.test.'
   const panel=page.locator('#proposals > details').filter({has:page.locator('summary').filter({hasText:name+' · 192.0.2.50 · '+state})})
   if(await panel.getAttribute('open')===null)await panel.locator(':scope > summary').click()
   assert.equal(await panel.locator('tbody tr').count(),4)
   return panel
  }
  async function proposal(num){
   await login('developer')
   await page.getByText('Request a device').click()
   const fields={'Hostname':'printer-'+num+'.lab.test','MAC address':'02:00:00:00:00:'+num,'Owner':'Facilities','Reason':'Replace lobby printer','Retire on':'2030-01-01'}
   for(const [label,value] of Object.entries(fields))await page.getByLabel(label,{exact:true}).fill(value)
   await button('Submit request').click()
   await msg(/Claim held/)
   await login('reviewer')
   const panel=await expand(num,'proposed')
   const ID=(await panel.locator('[id^="steps-"]').getAttribute('id')).slice(6)
   const Revision=(await panel.locator('code').textContent()).split(' ')[1]
   writeFileSync('/tmp/approved.json',JSON.stringify({ID,Revision}))
   await button('Approve this revision').click()
   await msg(/Approved. Provider/)
   stamp('approved '+num)
   await login('token')
   await expand(num,'approved')
   await button('Apply approved change').click()
  }
  async function verify(num){
   await login('client')
   await page.locator('#report').setInputFiles('/tmp/client-report')
   await button('Verify observations').click()
   await msg(/Verified the client/)
   const panel=await expand(num,'verified')
   await panel.getByText('View change history and observations').click()
   await panel.getByRole('cell',{name:'Verified with a real client'}).waitFor()
   await panel.getByText('Raw history').click()
   await panel.locator('pre').filter({hasText:'Renewed'}).waitFor()
   const events=JSON.parse(await panel.locator('pre').textContent())
   assert.ok(events.some(e=>e.Kind==='observation'&&e.Body.Client.Renewed>e.Body.Client.Bound))
   assert.ok(events.every(e=>e.Kind!=='refresh'&&[e.Body.ID,e.Body.Plan?.ID,e.Body.Client?.ID].includes(events[0].Body.Plan.ID)))
   stamp('lease, options, DNS and evidence '+num)
  }
  try{
   switch(phase){
   case 'first':
    await login('token')
    await page.locator('#csv').setInputFiles('/tmp/plan.csv')
    await button('Preview').click()
    await page.getByText('Preview only.',{exact:false}).waitFor()
    assert.match(await page.locator('#findings').innerText(),/PTR differs/)
    stamp('first discrepancy')
    await button('Save observations').click()
    await page.getByText('Read-only comparison.',{exact:false}).waitFor()
    await proposal('07')
    await msg(/Uncertain PTR/)
    stamp('partial result shown')
    break
   case 'recover':
    await login('token')
    await expand('07','publishing-PTR')
    await button('Check live state and retry').click()
    await msg(/Waiting for acquisition/)
    stamp('recovered')
    break
   case 'retire':
    await verify('07')
    await login('developer')
    await expand('07','verified')
    await page.getByLabel('Retirement reason').fill('Replace device')
    await button('Request retirement').click()
    await msg(/retire-proposed/)
    await login('reviewer')
    await expand('07','retire-proposed')
    await button('Approve retirement').click()
    await msg(/retire-approved/)
    await login('token')
    await expand('07','retire-approved')
    await button('Withdraw approved values').click()
    await msg(/on-hold/)
    const panel=await expand('07','on-hold')
    assert.match(await panel.innerText(),/Cache deadline.*Earliest release/)
    assert.match(await panel.innerText(),/Wait until the earliest release time/)
    await button('Check for safe release').click()
    await panel.locator('summary').first().waitFor()
    await panel.locator('p').filter({hasText:/Cache deadline.*Earliest release/}).waitFor({state:'attached'})
    await panel.getByRole('listitem',{includeHidden:true}).filter({hasText:'Wait until the earliest release time'}).waitFor({state:'attached'})
    stamp('retirement held')
    break
   case 'reuse':
    await login('token')
    for(let i=0;i<30;i++){
     await expand('07','on-hold')
     const response=page.waitForResponse(r=>r.url().endsWith('/v1/release'))
     await button('Check for safe release').click()
     const status=(await (await response).json()).State
     if(status==='retired'){await msg(/ · retired/);break}
     assert.equal(status,'on-hold')
     await new Promise(r=>setTimeout(r,2000))
    }
    await expand('07','retired')
    await proposal('08')
    await msg(/Waiting for acquisition/)
    stamp('approved reuse')
    break
   case 'exit':
    await verify('08')
    await login('token')
    const download=page.waitForEvent('download')
    await button('Export configuration').click()
    await (await download).saveAs('/tmp/browser-exit.json')
    const out=JSON.parse(readFileSync('/tmp/browser-exit.json'))
    assert.deepEqual(out.Ownership.map(w=>w.State).sort(),['retired','verified'])
    assert.equal(out.Inventory.Network.Reservations.length,2)
    assert.ok(out.History.length>10&&out.Exceptions.length)
    stamp('exported configuration and history')
    break
   default:throw Error('unknown phase')
   }
   assert.deepEqual(errors,[])
   console.log('PASS',phase,browser.version())
  }catch(err){console.error(await page.locator('#message').textContent());throw err}
 }finally{await browser.close()}
}
run().catch(e=>{console.error(e);process.exitCode=1})
