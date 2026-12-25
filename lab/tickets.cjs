const {chromium}=require('./playwright-core')
const {readFileSync}=require('node:fs')
const assert=require('node:assert/strict')
async function run(){
 const browser=await chromium.launch({timeout:90000})
 try{
  const page=await browser.newPage()
  page.setDefaultTimeout(30000)
  await page.goto('http://127.0.0.1:8771/')
  await page.getByLabel('Access token').fill(readFileSync('/tmp/client','utf8').trim())
  await page.getByRole('button',{name:'Connect',exact:true}).click()
  await page.locator('#message').filter({hasText:/findings at last check|No plan yet/}).waitFor()
  await page.locator('#proposals > details > summary').filter({hasText:'printer-07'}).click()
  const link=page.getByRole('link',{name:'Ticket NET-1',exact:true})
  assert.equal(await link.getAttribute('href'),'http://127.0.0.1:8092/browse/NET-1')
  assert.equal(await link.getAttribute('rel'),'noopener noreferrer')
  console.log('PASS Chromium '+browser.version()+' shows the ticket beside its change')
 }finally{await browser.close()}
}
run().catch(e=>{console.error(e);process.exit(1)})
