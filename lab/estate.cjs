const {chromium}=require('./playwright-core')
const {readFileSync}=require('node:fs')
const assert=require('node:assert/strict')
async function run(){
 const browser=await chromium.launch({timeout:90000})
 try{
  const page=await browser.newPage()
  const errors=[]
  page.on('pageerror',e=>errors.push(e.message))
  page.setDefaultTimeout(25000)
  const login=async who=>{
   await page.goto('http://127.0.0.1:8771/')
   await page.getByLabel('Access token').fill(readFileSync('/tmp/'+who,'utf8').trim())
   await page.getByRole('button',{name:'Connect',exact:true}).click()
   await page.getByRole('status').filter({hasText:/findings at last check|No plan yet/}).waitFor()
  }
  await login('netops')
  const choice=page.getByLabel('Site',{exact:true})
  assert.equal(await choice.locator('option').count(),2)
  assert.match(await page.locator('#scope').innerText(),/bench/)
  assert.match(await page.locator('#proposals').innerText(),/printer-07\.lab\.test\. · 192\.0\.2\.50/)
  // Keyboard selection. The first site's data must be gone before the second loads.
  await choice.focus()
  await page.keyboard.press('ArrowDown')
  await page.locator('#scope').filter({hasText:'annex'}).waitFor()
  await page.getByRole('status').filter({hasText:/findings at last check/}).waitFor()
  await page.locator('#proposals').filter({hasText:'printer-09.lab.test.'}).waitFor({state:'attached'})
  const text=await page.locator('#proposals').innerText()
  assert.match(text,/198\.18\.32\.255/)
  assert.doesNotMatch(text,/192\.0\.2\.50/)
  assert.doesNotMatch(await page.locator('main').innerText(),/plotter/)
  await login('guest')
  assert.equal(await page.locator('#site-choice').isVisible(),false)
  assert.match(await page.locator('#scope').innerText(),/guest-tenant/)
  assert.doesNotMatch(await page.locator('body').innerText(),/annex|printer-0/)
  assert.deepEqual(errors,[])
  console.log('PASS Chromium '+browser.version()+' keyboard site choice, no carried-over data and a tenant with one site')
 }finally{await browser.close()}
}
run().catch(e=>{console.error(e);process.exit(1)})
