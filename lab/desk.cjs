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
   }while(loading.size||Date.now()-lastResponse<400)
  }
  async function status(){
   await settle()
   const message=await page.locator('#message').innerText()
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
    await page.goto(origin+'/')
    const field=page.getByLabel('Access token',{exact:true})
    const token=fs.readFileSync('/tmp/'+roles.get(arg),'utf8').trim()
    if(!/^[0-9a-f]{64}$/.test(token))throw Error('Missing role')
    try{
     await field.fill(token)
     await page.getByRole('button',{name:'Connect',exact:true}).click()
     await page.locator('#workspace').waitFor({timeout:15000})
    }finally{
     // The console clears credentials on submit. Filling an empty field
     // again steals keyboard focus and can imply a failed sign-in.
     if(await field.inputValue())await field.fill('')
    }
   }else if(line==='look'){
    return {text:await page.locator('body').ariaSnapshot()}
   }else if(line==='text'){
    return {text:await page.locator('body').innerText()}
   }else if(line==='picture'){
    file='screen.png'
    // Full-page capture otherwise paints the sticky status over the table
    // at the current scroll position. Put the operator back where they were.
    const pos=await page.evaluate(()=>{const at=[scrollX,scrollY];scrollTo(0,0);return at})
    try{
     await page.screenshot({path:'/tmp/'+file,fullPage:true,mask:[page.locator('#token')],maskColor:'#29444b'})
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
    }else await control.click()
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

  await page.goto(origin+'/')
  send({text:'Chromium '+browser.version()+' ready.'})
  for await(const line of createInterface({input:process.stdin,crlfDelay:Infinity})){
   try{
    const result=await command(line)
    if(errors)result.error='Page error. Record this action and check the current state before continuing.'
    send(result)
   }catch{
    // Never print a Playwright trace. Login actions can include input values.
    send({error:'Browser action failed. Check the field, role or current state with look.'})
   }
  }
 }finally{await browser.close()}
}
run().catch(()=>{send({error:'Browser startup or shutdown failed.'});process.exitCode=1})
