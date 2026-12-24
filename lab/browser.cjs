const {chromium} = require('./playwright-core')
const {readFileSync} = require('node:fs')
const assert = require('node:assert/strict')
async function main() {
 const browser = await chromium.launch({timeout:90000})
 try {
  const page = await browser.newPage()
  const errors=[]
  page.on('pageerror',e=>errors.push(e.message))
  page.setDefaultTimeout(60000)
  await page.goto('http://127.0.0.1:8771/')
  await page.getByLabel('Access token').fill(readFileSync('/tmp/token','utf8').trim())
  await page.getByRole('button',{name:'Connect',exact:true}).click()
  await page.locator('#workspace').waitFor()
  if(process.argv[2]==='offline')await page.getByText('No plan yet.',{exact:false}).waitFor()
  await page.locator('#csv').setInputFiles('/tmp/plan.csv')
  await page.getByRole('button',{name:'Preview'}).click()
  await page.getByText('Preview only.',{exact:false}).waitFor()
  if(process.argv[2]==='ddns-cache'){
   const table=await page.locator('#assignments').innerText()
   assert.match(table,/station-77[.]lab[.]test/)
   assert.match(table,/NXDOMAIN · Negative TTL/)
   assert.match(table,/192[.]0[.]2[.]1[0-4][0-9] · TTL [1-9]/)
   const deadlines=page.locator('#findings tbody tr').filter({hasText:'Repeat both lookups after'})
   assert.equal(await deadlines.count(),2)
   assert.match((await deadlines.allTextContents()).join(' '),/A differs from the authority.*PTR differs from the authority/s)
   assert.deepEqual(errors,[])
   console.log('PASS Chromium',browser.version(),'shows cache deadlines for A and PTR after D2 removal')
   return
  }
  assert.match(await page.locator('#assignments').innerText(),/plotter.lab.test/)
  if(process.argv[2]==='offline'){
   assert.equal(await page.locator('#sources .bad').count(),4)
   assert.match(await page.locator('#findings').innerText(),/unavailable/i)
  }else{
   assert.equal(await page.locator('#sources .bad').count(),0)
   assert.match(await page.locator('#assignments').innerText(),/unexpected.lab.test/)
   assert.match(await page.locator('#findings').innerText(),/Reservation differs/)
   if(process.argv[2]==='leased'){
    assert.match(await page.locator('#assignments').innerText(),/192.0.2.46 · 02:00:00:00:00:45/)
    assert.match(await page.locator('#assignments').innerText(),/Active/)
    assert.match(await page.locator('#findings').innerText(),/Lease conflict/)
    const sides=await page.locator('#repairs tbody tr').allInnerTexts()
    const has=(...parts)=>assert.ok(sides.some(x=>parts.every(p=>x.includes(p))),parts.join(' '))
    has('the plan, 192.0.2.45','plotter.lab.test. A','192.0.2.46','192.0.2.45 TTL 20')
    has('the plan, 192.0.2.45','Kea','192.0.2.46 plotter','192.0.2.45 plotter.lab.test')
    has('the plan, 192.0.2.45','45.2.0.192.in-addr.arpa. PTR','unexpected.lab.test.','plotter.lab.test. TTL 20')
    has('what the device uses, 192.0.2.46','Address plan','192.0.2.45','192.0.2.46')
    has('what the device uses, 192.0.2.46','46.2.0.192.in-addr.arpa. PTR','absent','plotter.lab.test. TTL 20')
    console.log('PASS both ways to repair the discrepancy are shown with old and new values')
   }
  }
  await page.getByRole('button',{name:'Save observations'}).click()
  await page.getByText('Read-only comparison.',{exact:false}).waitFor()
  await page.locator('#search').fill('nonexistent')
  assert.equal(await page.locator('#assignments tbody tr').count(),0)
  await page.locator('#search').fill('facilities')
  assert.equal(await page.locator('#assignments tbody tr').count(),1)
  const download=page.waitForEvent('download')
  await page.getByRole('button',{name:'Export history'}).click()
  const file=await (await download).path()
  const history=JSON.parse(readFileSync(file,'utf8'))
  assert.equal(history.at(-1).Kind,'refresh')
  assert.equal(history.at(-1).Body.Plan[0].Address,'192.0.2.45')
  if(process.argv[2]==='ddns'){
   await page.getByRole('heading',{name:'Who updates DNS?'}).waitFor()
   assert.match(await page.locator('#dynamic-status').innerText(),/Static device changes are blocked/)
   assert.match(await page.locator('#findings').innerText(),/Kea DDNS/)
   for(const role of ['developer','reviewer','client']){
    await page.goto('http://127.0.0.1:8771/')
    const leave=page.getByRole('button',{name:'Disconnect',exact:true})
    if(await leave.isVisible())await leave.click()
    await page.getByLabel('Access token').fill(readFileSync('/tmp/'+role,'utf8').trim())
    await page.getByRole('button',{name:'Connect',exact:true}).click()
    await page.locator('#message').filter({hasText:'findings at last check'}).waitFor()
    await page.locator('#proposals > details > summary').filter({hasText:'proposed'}).click()
    assert.equal(await page.locator('#request-panel').isVisible(),false)
    assert.equal(await page.locator('#observer').isVisible(),false)
    // Nothing may be approved or applied here. Giving up a claim writes nothing.
    const may={developer:['Cancel this request'],reviewer:['Reject this request'],client:[]}[role]
    assert.deepEqual(await page.locator('#proposals button').allInnerTexts(),may)
    assert.equal(await page.locator('#bulk-panel').isVisible(),false)
    assert.equal(await page.locator('#proposals tbody tr').count(),4)
   }
   console.log('PASS dynamic ownership warning, visible history and no competing role controls')
  }
  if(process.argv[2]==='decline'){
   const issue=page.locator('#findings tbody tr').filter({hasText:'Client declined this address'})
   assert.equal(await issue.count(),1)
   assert.match(await issue.innerText(),/192\.0\.2\.46/)
   assert.match(await issue.innerText(),/Keep the address on hold/)
   console.log('PASS declined address shown separately from CSV intent with hold guidance')
  }
  if(process.argv[2]==='ha'){
   await page.getByText('DHCP peer coverage',{exact:true}).waitFor()
   assert.match(await page.locator('#pair-status').innerText(),/settings agree/)
   assert.equal(await page.locator('#pair-members tbody tr').count(),2)
   const peers=await page.locator('#pair-members').innerText()
   for(const term of ['primary','standby','first','second','hot-standby'])assert.ok(peers.includes(term))
   console.log('PASS independent hot-standby readback and observed settings comparison')
  }
  if(process.argv[2]==='relay'){
   await page.getByText('DHCP relay and client policy',{exact:true}).waitFor()
   assert.match(await page.locator('#relay-coverage').innerText(),/192\.0\.2\.1/)
   const policy=await page.locator('#policy-options').innerText()
   assert.match(policy,/routers = 192\.0\.2\.1/)
   assert.match(policy,/Client class LabPrint/)
   assert.match(policy,/ntp-servers = 192\.0\.2\.10/)
   assert.match(await page.locator('#findings').innerText(),/Client classes can add options/)
   console.log('PASS Kea relay address, subnet options, class and finding')
  }
  if(process.argv[2]==='views'){
   await page.getByText('DNS views',{exact:true}).waitFor()
   assert.equal(await page.locator('#viewResults tbody tr').count(),3)
   const text=await page.locator('#viewResults').innerText()
   for(const ip of ['192.0.2.46','192.0.2.48','192.0.2.49'])assert.ok(text.includes(ip))
   assert.equal((text.match(/Both observers returned/g)??[]).length,3)
   console.log('PASS two views and three matched probes')
  }
  if(process.argv[2]==='replicas'){
   await page.getByText('Authoritative DNS replication').waitFor()
   assert.match(await page.locator('#replicaStatus').innerText(),/selected answers match/)
   assert.equal(await page.locator('#serials tbody tr').count(),2)
   assert.match(await page.locator('#assignments').innerText(),/secondary 192.0.2.12:5300/)
   console.log('PASS secondary answers and both zone comparisons')
  }
  if(process.argv[2]==='signed'){
   await page.getByText('DNSSEC validation').waitFor()
   assert.match(await page.locator('#decision').innerText(),/Validated at bench\/internal/)
   assert.match(await page.locator('#chain').innerText(),/NOERROR/)
   console.log('PASS DNSSEC observation and resolver status')
  }
  if(process.argv[2]==='dual'||process.argv[2]==='signed'){
   await page.getByText('IPv6 addresses and delegated prefixes').waitFor()
   assert.match(await page.locator('#leases6').innerText(),/2001:db8:7::100/)
   assert.match(await page.locator('#leases6').innerText(),/2001:db8:7100::\/64/)
   const field=page.getByLabel('IPv6 address or prefix')
   const lookup=async query=>{
    await field.fill(query)
    await page.getByRole('button',{name:'Check DHCPv6'}).click()
   }
   await lookup('2001:db8:7100::42')
   await page.locator('#coverage6').filter({hasText:'1 active /64 delegations out of 65536'}).waitFor()
   assert.equal(await page.locator('#leases6 tbody tr').count(),1)
   assert.match(await page.locator('#leases6').innerText(),/IA_PD/)
   await lookup('2001:db8:7100:1::/64')
   await page.locator('#leases6').filter({hasText:'No matching lease observed'}).waitFor()
   await lookup('2001:db8:7100::1/64')
   await page.locator('#scope6').filter({hasText:'canonical network prefix'}).waitFor()
   assert.equal(await page.locator('#leases6 tbody tr').count(),0)
   await lookup('2001:db8:7::100')
   await page.locator('#leases6').filter({hasText:'IA_NA'}).waitFor()
   assert.equal(await page.locator('#leases6 tbody tr').count(),1)
   console.log('PASS scoped IPv6 browser inventory, host inside prefix, pool counts, no match and invalid network')
  }
  if(process.argv[2]==='proposals'){
   const login=async name=>{
    const leave=page.getByRole('button',{name:'Disconnect',exact:true})
    if(await leave.isVisible())await leave.click()
    await page.getByLabel('Access token').fill(readFileSync('/tmp/'+name,'utf8').trim())
    await page.getByRole('button',{name:'Connect',exact:true}).click()
   }
   await login('developer')
   await page.getByText('Request a device').click()
   const fields={'Hostname':'printer-09.lab.test','MAC address':'02:00:00:00:00:09','Owner':'Facilities','Reason':'Browser rehearsal','Retire on':'2030-01-01'}
   for(const [key,value] of Object.entries(fields))await page.getByLabel(key,{exact:true}).fill(value)
   await page.getByRole('button',{name:'Submit request'}).click()
   await page.getByText('Claim held.',{exact:false}).waitFor()
   await login('reviewer')
   const pending=page.locator('details').filter({has:page.getByRole('button',{name:'Approve this revision',includeHidden:true})}).filter({hasText:'printer-09.lab.test.'})
   await pending.locator(':scope > summary').click()
   assert.equal(await pending.locator('tbody tr').count(),4)
   await pending.getByRole('button',{name:'Approve this revision'}).click()
   await page.getByText('Approved. Provider execution is a separate step.').waitFor()
   console.log('PASS separate browser identities, four-step plan, approval')
  }
  assert.deepEqual(errors,[])
  console.log('PASS Chromium',browser.version(),process.argv[2], 'login, preview, coverage, refresh, filter, export')
 }finally{await browser.close()}
}
main().catch(e=>{console.error(e);process.exitCode=1})
