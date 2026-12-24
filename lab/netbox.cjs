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
  await login('developer')
  assert.equal(await page.locator('#netbox').isVisible(),false)
  await login('netops')
  assert.equal(await page.getByRole('button',{name:'Save observations'}).isVisible(),false)
  // Keyboard only for the read and the save.
  const read=page.getByRole('button',{name:'Read NetBox',exact:true})
  await read.focus()
  await page.keyboard.press('Enter')
  const status=page.locator('#netbox-status')
  await status.filter({hasText:/1 devices, 109 held/}).waitFor()
  assert.match(await page.locator('#netbox-held').innerText(),/192\.0\.2\.52 - 192\.0\.2\.53/)
  assert.match(await page.locator('#netbox-held').innerText(),/no visible interface with a primary unicast MAC/)
  assert.match(await page.locator('#netbox-rows').innerText(),/plotter\.lab\.test\.[\s\S]*description/)
  assert.match(await page.locator('#netbox-changes').innerText(),/192\.0\.2\.54\s+claim missing/)
  const save=page.getByRole('button',{name:'Save this NetBox plan',exact:true})
  await save.focus()
  await page.keyboard.press('Enter')
  await page.getByRole('status').filter({hasText:/findings at last check/}).waitFor()
  await read.click()
  await status.filter({hasText:/This is the saved plan/}).waitFor()
  assert.deepEqual(errors,[])
  console.log('PASS Chromium '+browser.version()+' role visibility, held addresses, differences and keyboard save')
 }finally{await browser.close()}
}
run().catch(e=>{console.error(e);process.exit(1)})
