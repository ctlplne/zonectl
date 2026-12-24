const {chromium}=require('./playwright-core')
const {readFileSync}=require('node:fs')
const assert=require('node:assert/strict')
async function run(){
 const browser=await chromium.launch({timeout:90000})
 try{
  const page=await browser.newPage()
  const errors=[]
  page.on('pageerror',e=>errors.push(e.message))
  page.setDefaultTimeout(30000)
  await page.goto('http://127.0.0.1:8771/')
  await page.getByLabel('Access token').fill(readFileSync('/tmp/developer','utf8').trim())
  await page.getByRole('button',{name:'Connect',exact:true}).click()
  const ready=()=>page.locator('#message').filter({hasText:/findings at last check/}).waitFor()
  await ready()
  const choice=page.getByLabel('Site',{exact:true})
  const pick=async part=>{
   const text=(await choice.locator('option').allTextContents()).find(x=>x.includes(part))
   await choice.selectOption({label:text})
   await page.locator('#scope').filter({hasText:part}).waitFor()
   await ready()
  }
  await pick('192.0.2.0/24')
  await page.getByText('Request a device',{exact:true}).click()
  await page.getByLabel('MAC address',{exact:true}).waitFor()
  await pick('2001:db8:7::/64')
  await page.getByLabel('DUID',{exact:true}).waitFor()
  assert.equal(await page.getByLabel('MAC address',{exact:true}).count(),0)
  // The saved comparison holds the forward and reverse answers for IPv6 names.
  const answers=(await page.locator('#assignments tbody tr').first().locator('td').allInnerTexts())
  assert.match(answers[3],/2001:db8:7::46/)
  assert.match(answers[4],/NXDOMAIN/)
  const values={Hostname:'printer-09.lab.test',DUID:'00:03:00:01:02:00:00:00:00:09',Reason:'New printer','Retire on':'2030-01-01'}
  for(const [label,value] of Object.entries(values))await page.getByLabel(label,{exact:true}).fill(value)
  await page.locator('#request').getByLabel('Owner').fill('Facilities')
  await page.getByRole('button',{name:'Submit request'}).click()
  await page.locator('#message').filter({hasText:/Claim held/}).waitFor()
  await page.locator('#proposals').filter({hasText:/printer-09\.lab\.test\. · 2001:db8:7::51 · proposed/}).waitFor()
  assert.deepEqual(errors,[])
  console.log('PASS Chromium '+browser.version()+' asks for a DUID at the IPv6 site and for a MAC address at the other')
 }finally{await browser.close()}
}
run().catch(e=>{console.error(e);process.exit(1)})
