const {chromium}=require('./playwright-core')
const {readFileSync,writeFileSync}=require('node:fs')
const assert=require('node:assert/strict')
async function run(){
 const browser=await chromium.launch({timeout:90000})
 try{
  const page=await browser.newPage()
  const errors=[]
  page.on('pageerror',e=>errors.push(e.message))
  page.setDefaultTimeout(40000)
  const message=t=>page.locator('#message').filter({hasText:t}).waitFor()
  const login=async who=>{
   await page.goto('http://127.0.0.1:8771/')
   await page.getByLabel('Access token').fill(readFileSync('/tmp/'+who,'utf8').trim())
   await page.getByRole('button',{name:'Connect',exact:true}).click()
   await message(/findings at last check|No plan yet/)
  }
  const head='name,device,owner,reason,retire_on\n'
  const row=n=>`printer-${n}.lab.test,02:00:00:00:00:${n},Facilities,New floor,2030-01-01\n`
  writeFileSync('/tmp/bad.csv',head+row(31)+row(31))
  writeFileSync('/tmp/good.csv',head+row(31)+row(32))
  await login('developer')
  await page.getByText('Request a device',{exact:true}).click()
  await page.getByLabel('Fill in from a template').selectOption('Printer')
  assert.equal(await page.locator('#request').getByLabel('Owner').inputValue(),'Facilities')
  assert.match(await page.getByLabel('Retire on').inputValue(),/^\d{4}-\d\d-\d\d$/)
  await page.getByText('Request several devices',{exact:true}).click()
  await page.getByLabel('Device list').setInputFiles('/tmp/bad.csv')
  await page.getByRole('button',{name:'Preview these devices'}).click()
  await page.locator('#bulk-rows').filter({hasText:/already in use/}).waitFor()
  assert.equal(await page.locator('#bulk-submit').isVisible(),false)
  await page.getByLabel('Device list').setInputFiles('/tmp/good.csv')
  await page.getByRole('button',{name:'Preview these devices'}).click()
  await page.locator('#bulk-rows').filter({hasText:/192\.0\.2\.54[\s\S]*192\.0\.2\.55/}).waitFor()
  await page.getByRole('button',{name:'Submit all of them'}).click()
  await message(/2 devices requested as batch-/)
  await login('reviewer')
  await page.getByRole('button',{name:/^Approve all of batch-[0-9a-f]{8}$/}).click()
  await message(/An operator applies the batch/)
  await login('netops')
  await page.getByRole('button',{name:/^Apply all of batch-[0-9a-f]{8}$/}).click()
  await message(/waits for its own client check/)
  assert.deepEqual(errors,[])
  console.log('PASS Chromium '+browser.version()+' template, preview with a problem, submit, approve and apply of a batch by role')
 }finally{await browser.close()}
}
run().catch(e=>{console.error(e);process.exit(1)})
