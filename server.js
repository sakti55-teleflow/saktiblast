'use strict';
const express = require('express');
const {Client,LocalAuth} = require('whatsapp-web.js');
const QRCode = require('qrcode');
const fs = require('fs');
const app = express();
app.use(express.json({limit:'20kb'}));
const clients = new Map();
const DATA = process.env.WA_SESSION_DIR || '/tmp/wa_sessions';
fs.mkdirSync(DATA,{recursive:true});
const DASHBOARD_URL = (process.env.DASHBOARD_URL || '').replace(/\/$/,'');
const SECRET = process.env.WA_GATEWAY_SECRET || '';
app.use((req,res,next)=>{
  if(!SECRET || req.get('X-Gateway-Key')!==SECRET) return res.status(401).json({error:'unauthorized'});
  next();
});
const pendingAcks = new Map();
async function notifyAck(messageId,ack){
  if(!DASHBOARD_URL || !SECRET) { console.error('DASHBOARD_URL or WA_GATEWAY_SECRET missing'); return; }
  const body = JSON.stringify({message_id:messageId,ack});
  for(let attempt=0;attempt<5;attempt++){
    try{
      const controller=new AbortController();
      const timer=setTimeout(()=>controller.abort(),10000);
      let response;
      try {response=await fetch(DASHBOARD_URL+'/gateway/ack',{method:'POST',headers:{'Content-Type':'application/json','X-Gateway-Key':SECRET},body,signal:controller.signal});}
      finally {clearTimeout(timer);}
      if(response.ok) return;
      console.error('ACK callback status',response.status);
    }catch(err){console.error('ACK callback',err.message);}
    await new Promise(resolve=>setTimeout(resolve,1000*(attempt+1)));
  }
  // In-memory fallback for transient errors; not durable across restarts.
  pendingAcks.set(messageId,ack);
}
setInterval(()=>{
  for(const [id,ack] of pendingAcks){
    pendingAcks.delete(id);
    notifyAck(id,ack).catch(console.error);
  }
},60000).unref();
function getClient(id){
  id=String(id);
  if(!/^\d{1,12}$/.test(id)) throw Error('invalid user id');
  if(clients.has(id)) return clients.get(id);
  const state={status:'initializing',qr:null,client:null};
  const client=new Client({authStrategy:new LocalAuth({clientId:'worker_'+id,dataPath:DATA}),puppeteer:{headless:true,args:['--no-sandbox','--disable-setuid-sandbox']}});
  state.client=client;
  client.on('qr',async qr=>{state.status='scan_required';state.qr=await QRCode.toDataURL(qr)});
  client.on('authenticated',()=>{state.status='authenticated';state.qr=null});
  client.on('ready',()=>{state.status='ready';state.qr=null});
  client.on('auth_failure',()=>{state.status='auth_failed';state.qr=null});
  client.on('disconnected',()=>{state.status='disconnected';state.qr=null});
  client.on('message_ack',(msg,ack)=>{
    // ACK_SERVER=1; later ACK_DEVICE=2 and ACK_READ=3 also imply server receipt.
    if(ack>=1 && ack<=4 && msg.fromMe && msg.id && msg.id._serialized){
      notifyAck(msg.id._serialized,ack).catch(console.error);
    }
  });
  clients.set(id,state);
  client.initialize().catch(err=>{state.status='error';state.qr=null;console.error('WA initialize',id,err.message)});
  return state;
}
app.get('/session/:id',(req,res)=>{try{const s=getClient(req.params.id);res.json({status:s.status,qr:s.qr})}catch(e){res.status(400).json({error:e.message})}});
app.post('/disconnect/:id',async(req,res)=>{const id=String(req.params.id);const s=clients.get(id);try{if(s){await s.client.logout().catch(()=>{});await s.client.destroy().catch(()=>{});clients.delete(id)}res.json({status:'disconnected'})}catch(e){res.status(500).json({error:'disconnect_failed'})}});
app.post('/send',async(req,res)=>{
 try{
  const {user_id,phone,message}=req.body;
  if(!/^\+?\d{8,16}$/.test(String(phone))||typeof message!=='string'||!message.trim()||message.length>2000)return res.status(400).json({error:'invalid_input'});
  const s=clients.get(String(user_id));if(!s||s.status!=='ready')return res.status(409).json({error:'sender_not_ready'});
  const digits=String(phone).replace(/\D/g,'');
  const number=await s.client.getNumberId(digits);
  if(!number)return res.status(400).json({error:'recipient_not_on_whatsapp'});
  const result=await s.client.sendMessage(number._serialized,message);
  res.json({status:'submitted',message_id:result.id._serialized});
 }catch(e){console.error('send error',e.message);res.status(500).json({error:'send_failed'})}
});
app.listen(Number(process.env.PORT||3001),'0.0.0.0',()=>console.log('WA gateway listening'));
