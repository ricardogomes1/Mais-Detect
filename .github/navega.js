const {chromium}=require('playwright-core');const S=process.argv[2]+'\\';
(async()=>{const b=await chromium.launch({channel:'msedge'});console.log('navegador',b.version());
const nova=async(t,w=1500,h=900)=>{const c=await b.newContext({viewport:{width:w,height:h},colorScheme:t}),p=await c.newPage();p.on('pageerror',e=>console.log('ERRO JS',e.message));return p};
const sobra=async(p,n)=>{const o=await p.evaluate(()=>{const c=document.querySelector('.corpo');return [c.scrollWidth-c.clientWidth,document.documentElement.scrollWidth-innerWidth]});if(o[0]>0||o[1]>0)console.log('SOBRA',n,o)};
for(const t of ['light','dark']){const p=await nova(t,t==='light'?1500:1280,t==='light'?900:768);await p.goto('http://localhost:8787/');await p.waitForTimeout(4000);
 console.log('trava',!!(await p.$('#mdTrava')));await p.screenshot({path:S+`d-${t}-trava.png`});await p.fill('#mdTrava input','errada');await p.click('#mdTrava button');await p.waitForTimeout(2500);console.log('continua com senha errada',!!(await p.$('#mdTrava')));
 await p.fill('#mdTrava input','teste');await p.click('#mdTrava button');await p.waitForTimeout(6000);console.log('trava saiu',!(await p.$('#mdTrava')));
 for(const a of await p.$$eval('#tabs button',x=>x.map(y=>y.dataset.a))){try{await p.click(`#tabs button[data-a=${a}]`,{timeout:5000});await p.waitForTimeout(2500);await p.screenshot({path:S+`d-${t}-${a}.png`});await sobra(p,a)}catch(e){console.log('FALHOU',a,e.message.slice(0,200))}}
 await p.click('#bTema');console.log('tema',await p.evaluate(()=>document.documentElement.dataset.tema));
 const c=await nova(t);await c.goto('http://localhost:8800/');await c.waitForTimeout(2500);console.log('central: login na tela',await c.$eval('#login',x=>getComputedStyle(x).display),'sair',await c.$eval('#btSair',x=>getComputedStyle(x).display));await c.screenshot({path:S+`c-${t}-visao.png`});
 await c.goto('http://localhost:8800/#/cliente/padaria-silva');await c.waitForTimeout(2000);await c.screenshot({path:S+`c-${t}-cliente.png`});await c.goto('http://localhost:8800/#/cliente/padaria-silva/maquina/SRV-REAL');await c.waitForTimeout(2000);await c.screenshot({path:S+`c-${t}-maquina.png`});
 for(const x of ['Baixar PDF desta máquina']){try{const [w]=await Promise.all([c.waitForEvent('download',{timeout:60000}),c.click('text='+x)]);console.log('pdf',w.suggestedFilename())}catch(e){console.log('pdf',e.message.slice(0,150))}}}
await b.close()})().catch(e=>{console.log('FALHA',e.message);process.exit(1)});
