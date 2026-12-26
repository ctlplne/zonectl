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
   await page.locator('#message').filter({hasText:/findings at last check|No plan yet/}).waitFor()
   await page.getByText('Restored database',{exact:true}).click()
   await page.getByRole('button',{name:'Compare after a restore'}).click()
   await page.locator('#restore-state').filter({hasText:/lacks the last change/}).waitFor()
   await page.locator('#restore-items tr').filter({hasText:'printer-07'}).filter({hasText:'current lease agrees with the reservation for 02:00:00:00:00:08'}).waitFor()
  }
  await login('netops')
  assert.equal(await page.getByRole('button',{name:'Accept this comparison'}).isVisible(),false)
  await login('reviewer')
  await page.locator('#restore-items').filter({hasText:/printer-07[\s\S]*verified[\s\S]*superseded[\s\S]*Not in this history/}).waitFor()
  await page.getByLabel('Reason to accept').fill('Backup restored after a disk failure')
  await page.getByRole('button',{name:'Accept this comparison'}).click()
  await page.locator('#restore-state').filter({hasText:/Accepted\. Changes can be applied again/}).waitFor()
  assert.equal(await page.getByRole('button',{name:'Accept this comparison'}).isVisible(),false)
  assert.deepEqual(errors,[])
  console.log('PASS operator and approver both saw the current replacement lease before acceptance')
  console.log('PASS Chromium '+browser.version()+' shows the comparison to an operator and lets only the approver accept it')
 }finally{await browser.close()}
}
run().catch(e=>{console.error(e);process.exit(1)})
