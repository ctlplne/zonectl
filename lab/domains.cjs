const {chromium}=require('./playwright-core')
const {readFileSync,writeFileSync}=require('node:fs')
const assert=require('node:assert/strict')
async function run(){
 const browser=await chromium.launch({timeout:90000})
 try{
  const page=await browser.newPage()
  const errors=[]
  page.on('pageerror',e=>errors.push(e.message))
  page.setDefaultTimeout(25000)
  const message=t=>page.locator('#message').filter({hasText:t}).waitFor()
  const login=async who=>{
   await page.goto('http://127.0.0.1:8771/')
   await page.getByLabel('Access token').fill(readFileSync('/tmp/'+who,'utf8').trim())
   await page.getByRole('button',{name:'Connect',exact:true}).click()
   await message(/findings at last check|No plan yet/)
  }
  await login('developer')
  assert.equal(await page.locator('#domains-tools').isVisible(),false)
  await page.locator('#domains-alerts').filter({hasText:/edge\.signed\.test\.[\s\S]*Web team[\s\S]*unexpected ns9\.elsewhere\.test/}).waitFor()
  await login('netops')
  await page.locator('#estate-work, #domains-alerts').filter({hasText:'edge.signed.test.'}).first().waitFor()
  await page.getByRole('button',{name:'Check delegation now'}).click()
  await message(/Delegation checked/)
  await page.locator('#domains-list').filter({hasText:/Signed and linked/}).waitFor()
  writeFileSync('/tmp/wrong.csv','domain,owner\n')
  await page.getByLabel('Domain register').setInputFiles('/tmp/wrong.csv')
  await page.getByRole('button',{name:'Save this register'}).click()
  await message(/expected header/)
  await page.getByLabel('Domain register').setInputFiles('/tmp/register.csv')
  await page.getByRole('button',{name:'Save this register'}).click()
  await message(/Domain register saved/)
  assert.deepEqual(errors,[])
  console.log('PASS Chromium '+browser.version()+' shows the problem and its owner to every role. Only an operator can check and save')
 }finally{await browser.close()}
}
run().catch(e=>{console.error(e);process.exit(1)})
