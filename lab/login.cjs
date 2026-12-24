const {chromium}=require('./playwright-core')
const {readFileSync,writeFileSync}=require('node:fs')
const assert=require('node:assert/strict')
const password=readFileSync('/tmp/password','utf8').trim()
const mode=process.argv[2]
async function run(){
 const browser=await chromium.launch({timeout:90000})
 try{
  const errors=[]
  // Each person uses a browser of their own.
  const person=async()=>{
   const page=await (await browser.newContext()).newPage()
   page.on('pageerror',e=>errors.push(e.message))
   page.setDefaultTimeout(30000)
   return page
  }
  const keycloak=async(page,user)=>{
   await page.waitForURL(/127\.0\.0\.1:8180/)
   await page.locator('#username').fill(user)
   await page.locator('#password').fill(password)
   await page.locator('#kc-login').click()
   await page.waitForURL(/127\.0\.0\.1:8771/)
  }
  const signIn=async(page,user)=>{
   await page.goto('http://127.0.0.1:8771/')
   await page.getByRole('button',{name:'Sign in with Example'}).click()
   await keycloak(page,user)
  }
  const message=(page,t)=>page.locator('#message').filter({hasText:t}).waitFor()
  if(mode==='terminal'){
   const page=await person()
   await page.goto(readFileSync('/tmp/url','utf8').trim())
   await keycloak(page,'cleo')
   const text=await page.locator('#terminal-code').filter({hasText:'Code for the terminal'}).textContent()
   assert.match(text,/only if you started zonectl login yourself/)
   assert.equal(await page.locator('#workspace').isVisible(),false)
   writeFileSync('/tmp/code',/terminal: ([A-Z0-9]+)\./.exec(text)[1]+'\n')
   return
  }
  if(mode==='outage'){
   const page=await person()
   await page.goto('http://127.0.0.1:8771/')
   await page.getByRole('button',{name:'Sign in with Example'}).click()
   await message(page,/The sign-in service cannot be reached/)
   assert.equal(await page.getByLabel('Access token').isVisible(),true)
   return
  }
  const ana=await person()
  await signIn(ana,'ana')
  await message(ana,/findings at last check|No plan yet/)
  await ana.locator('#signed-in').filter({hasText:/ana#[0-9a-f]{16}/}).waitFor()
  assert.equal(new URL(ana.url()).hash,'')
  assert.deepEqual(await ana.context().cookies('http://127.0.0.1:8771/').then(c=>c.filter(x=>/zonectl/i.test(x.name))),[])
  assert.deepEqual(await ana.evaluate(()=>[sessionStorage.length,localStorage.length]),[0,0])
  await ana.getByText('Request a device',{exact:true}).click()
  for(const [k,v] of Object.entries({Hostname:'printer-07.lab.test','MAC address':'02:00:00:00:00:07',Reason:'Replace lobby printer','Retire on':'2030-01-01'}))await ana.getByLabel(k,{exact:true}).fill(v)
  await ana.locator('#request').getByLabel('Owner').fill('Facilities')
  await ana.getByRole('button',{name:'Submit request'}).click()
  await ana.locator('#proposals').filter({hasText:'printer-07.lab.test'}).waitFor()
  const ben=await person()
  await signIn(ben,'ben')
  await ben.locator('#proposals summary').filter({hasText:'printer-07.lab.test'}).click()
  await ben.getByRole('button',{name:'Approve this revision'}).click()
  await ben.locator('#proposals').filter({hasText:/approved/}).waitFor()
  await ben.getByRole('button',{name:'Disconnect'}).click()
  await ben.getByRole('button',{name:'Sign in with Example'}).waitFor()
  const dana=await person()
  await signIn(dana,'dana')
  await message(dana,/no single role here/)
  assert.equal(await dana.locator('#workspace').isVisible(),false)
  assert.deepEqual(errors,[])
  console.log('PASS Chromium '+browser.version()+' request and approval by two people through Keycloak, no stored token, and no access without a mapped group')
 }finally{await browser.close()}
}
run().catch(e=>{console.error(e);process.exit(1)})
