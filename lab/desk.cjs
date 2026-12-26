// This browser runs inside the isolated service network namespace. Its only
// control channel is stdin/stdout. The operator chooses every application step.
const {chromium}=require('./playwright-core')
const fs=require('node:fs')
const {createInterface}=require('node:readline')
const {setTimeout:delay}=require('node:timers/promises')
const origin='http://127.0.0.1:8771'
const roles=new Map([['operator','netops'],['requester','developer'],['approver','reviewer'],['observer','client']])
const files=new Map([['plan',['#csv','plan.csv']],['report',['#report','client-report']]])
const buttons=new Map([['Export configuration','export.json'],['Export history','history.json']])
const send=result=>console.log(JSON.stringify(result))

// Say which section to open if the control exists but its section is closed.
async function closed(control){
 for(const one of await control.all()){
  const section=await one.evaluate(x=>x.closest('details:not([open])')?.querySelector('summary')?.textContent?.trim()??'')
  if(section)return 'That control is in the closed section "'+section+'". Open it first with: click '+section
 }
 return ''
}
// Loading a whole page and fetching the inventory take longer than a click.
// Keep the wait bounded and never repeat a submission on the operator's behalf.
const pageWait={timeout:35000}
async function connectRole(page,url,readRole){
 let problem='Could not load the console. Check the exercise site before retrying the role.'
 try{
  if(!(await page.goto(url,pageWait))?.ok())return problem
  const field=page.getByLabel('Access token',{exact:true})
  await field.waitFor(pageWait)
  problem='The local role file is missing or invalid. Quit and reopen the desk on this site.'
  const token=readRole()
  if(!/^[0-9a-f]{64}$/.test(token))return problem
  problem='Could not submit the role. Use status and look to check who is signed in.'
  try{
   await field.fill(token,pageWait)
   await page.getByRole('button',{name:'Connect',exact:true}).click(pageWait)
  }finally{
   // The console clears the field on submit. Filling it again steals focus.
   if(await field.inputValue())await field.fill('')
  }
  problem='The desk could not open the workspace. Use status and look before retrying the role.'
  await page.locator('#workspace:visible, #message.bad:visible').first().waitFor({timeout:75000})
  if(!await page.locator('#workspace').isVisible())return problem
 }catch{return problem} // Playwright exceptions can contain field values.
}
module.exports={connectRole}

async function run(){
 const browser=await chromium.launch({timeout:90000})
 try{
  const page=await browser.newPage({viewport:{width:1360,height:960},serviceWorkers:'block'})
  page.setDefaultTimeout(6000)
  await page.route('**/*',route=>{
   const url=new URL(route.request().url())
   return url.origin===origin ? route.continue() : route.abort()
  })
  const loading=new Set()
  let errors=0
  let lastResponse=0
  page.on('request',r=>loading.add(r))
  function finished(r){loading.delete(r);lastResponse=Date.now()}
  page.on('requestfinished',finished)
  page.on('requestfailed',finished)
  page.on('pageerror',()=>{errors++})

  async function settle(){
   const until=Date.now()+35000
   do{
    await delay(120)
    if(Date.now()>until)throw Error('Pending response')
   }while(loading.size||Date.now()-lastResponse<400||await page.locator('button[aria-disabled="true"]').count())
  }
  async function status(){
   await settle()
   const message=await page.locator('#updates').innerText(pageWait)
   const invalid=await page.locator('input:visible:user-invalid:focus,textarea:visible:user-invalid:focus').evaluateAll(fields=>fields.map(f=>f.validationMessage))
   const focus=await page.evaluate(()=>{
    const el=document.activeElement
    return el===document.body?'':(el.labels?.[0]?.textContent||el.textContent||el.tagName).trim().slice(0,120)
   })
   return [message,...invalid,focus?'Focus on '+focus:''].filter(Boolean).join('\n')
  }
  async function command(line){
   const i=line.indexOf(' ')
   const op=i<0?line:line.slice(0,i)
   const arg=i<0?'':line.slice(i+1).trim()
   let file=''
   if(op==='role'&&roles.has(arg)){
    const error=await connectRole(page,origin+'/',()=>fs.readFileSync('/tmp/'+roles.get(arg),'utf8').trim())
    if(error)return {error}
   }else if(line==='look'){
    return {text:await page.locator('body').ariaSnapshot(pageWait)}
   }else if(line==='text'){
    return {text:await page.locator('body').innerText(pageWait)}
   }else if(line==='picture'){
    file='screen.png'
    // Full-page capture otherwise paints the sticky status over the table
    // at the current scroll position. Put the operator back where they were.
    const pos=await page.evaluate(()=>{const at=[scrollX,scrollY];scrollTo(0,0);return at})
    try{
     await page.screenshot({...pageWait,path:'/tmp/'+file,fullPage:true,mask:[page.locator('#token')],maskColor:'#29444b'})
    }finally{await page.evaluate(([x,y])=>scrollTo(x,y),pos)}
   }else if(op==='click'&&arg){
    const control=page.getByRole('button',{name:arg,exact:true})
     .or(page.getByRole('link',{name:arg,exact:true}))
     .or(page.locator('summary:visible').filter({hasText:arg}))
    if(await control.count()!==1)return {error:await closed(page.locator('button').filter({hasText:arg}))||'Choose one visible button, link or unique summary. Use look to see the labels.'}
    if(buttons.has(arg)){
     const download=page.waitForEvent('download',{timeout:18000}).catch(()=>null)
     await control.click()
     const item=await download
     if(!item)return {error:'No download received. '+await status()}
     file=buttons.get(arg)
     await item.saveAs('/tmp/'+file)
    }else await control.click(pageWait)
   }else if(op==='fill'&&arg.includes('=')){
    const idx=arg.indexOf('=')
    const label=arg.slice(0,idx).trim(),value=arg.slice(idx+1).trim()
    // The text around a list includes its entries, so only its role has the plain name.
    const field=page.getByLabel(label,{exact:true}).and(page.locator('input:visible:not([type=password]):not([type=file]),textarea:visible'))
     .or(page.getByRole('combobox',{name:label,exact:true}).and(page.locator('select:visible')))
    if(await field.count()!==1)return {error:await closed(page.getByLabel(label,{exact:true}))||'Choose one visible input by its label. Use look to see the labels.'}
    const entries=await field.evaluate(x=>x instanceof HTMLSelectElement?[...x.options].map(o=>o.label):null)
    if(entries&&!entries.includes(value))return {error:'This list has the entries '+entries.join(', ')+'.'}
    if(entries)await field.selectOption({label:value})
    else await field.fill(value)
   }else if(op==='key'&&['Tab','Shift+Tab','Enter','Space','Escape','ArrowDown','ArrowUp'].includes(arg)){
    await page.keyboard.press(arg)
   }else if(files.has(line)){
    const [selector,name]=files.get(line)
    const field=page.locator(selector)
    if(!await field.isVisible()||!fs.existsSync('/tmp/'+name))return {error:'The file or its visible upload field is missing.'}
    await field.setInputFiles('/tmp/'+name)
    return {text:(line==='plan'?'Attached the address plan. Select Preview or Save observations.':'Attached the client report. Select Verify observations to submit it.')+'\n'+await status()}
   }else if(line!=='status')return {error:'Unknown command. Type help.'}
   return {text:await status(),file}
  }

  await page.goto(origin+'/',pageWait)
  send({text:'Chromium '+browser.version()+' ready.'})
  for await(const line of createInterface({input:process.stdin,crlfDelay:Infinity})){
   try{
    const result=await command(line)
    if(errors)result.error='Page error. Record this action and check the current state before continuing.'
    send(result)
   }catch{
    // Never print a Playwright trace. Login actions can include input values.
    const op=line.split(' ',1)[0]
    const advice={
     look:'Could not read the accessibility tree. Try text.',
     text:'Could not read the page text. Try look.',
     picture:'Could not capture the page. Check the state with text before trying another picture.',
     role:'The workspace opened but the page did not settle. Use status and look to confirm the role.',
     click:'The click may have reached zonectl. Check status, the change and its history before trying again.'
    }
    send({error:Object.hasOwn(advice,op)?advice[op]:'Browser action failed. Check status and look before continuing.'})
   }
  }
 }finally{await browser.close()}
}
if(require.main===module)run().catch(()=>{send({error:'Browser startup or shutdown failed.'});process.exitCode=1})
