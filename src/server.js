import Fastify from 'fastify';
import cors from '@fastify/cors';
import rateLimit from '@fastify/rate-limit';
import { TelegramClient } from 'telegram';
import { StringSession } from 'telegram/sessions/index.js';
import { Api } from 'telegram';
import crypto from 'node:crypto';

const {
  PORT = 8080, SUPABASE_URL, SUPABASE_SERVICE_ROLE_KEY,
  TELEGRAM_API_ID, TELEGRAM_API_HASH, TELEGRAM_SESSION_ENCRYPTION_KEY,
  FRONTEND_ORIGIN = 'https://afcfb02c.telegram-core.pages.dev'
} = process.env;

for (const [k,v] of Object.entries({SUPABASE_URL,SUPABASE_SERVICE_ROLE_KEY,TELEGRAM_API_ID,TELEGRAM_API_HASH,TELEGRAM_SESSION_ENCRYPTION_KEY})) {
  if (!v) throw new Error('Missing required environment variable: '+k);
}
if (!/^[a-f0-9]{64}$/i.test(TELEGRAM_SESSION_ENCRYPTION_KEY)) {
  throw new Error('TELEGRAM_SESSION_ENCRYPTION_KEY must be exactly 64 hex characters');
}
const key = Buffer.from(TELEGRAM_SESSION_ENCRYPTION_KEY,'hex');
const apiId = Number(TELEGRAM_API_ID);
if (!Number.isInteger(apiId) || apiId <= 0) throw new Error('TELEGRAM_API_ID must be a positive integer');

const app = Fastify({ logger: true, bodyLimit: 16 * 1024 });
const pending = new Map();
const liveClients = new Map();
const PENDING_TTL = 5 * 60 * 1000;

await app.register(cors, {
  origin(origin, cb) {
    if (!origin || origin === FRONTEND_ORIGIN || origin === 'https://telegram-core.pages.dev' || /^https:\/\/[a-z0-9-]+\.telegram-core\.pages\.dev$/.test(origin)) return cb(null,true);
    return cb(new Error('Origin not allowed'),false);
  },
  methods: ['GET','POST','DELETE','OPTIONS'],
  allowedHeaders: ['Authorization','Content-Type']
});
await app.register(rateLimit, { max: 20, timeWindow: '1 minute' });

function encrypt(value) {
  const nonce = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm',key,nonce);
  const encrypted = Buffer.concat([cipher.update(value,'utf8'),cipher.final()]);
  return { encrypted: Buffer.concat([encrypted,cipher.getAuthTag()]).toString('base64'), nonce: nonce.toString('base64') };
}
function decrypt(encryptedBase64, nonceBase64) {
  const packed = Buffer.from(encryptedBase64,'base64');
  if (packed.length < 17) throw new Error('Stored session is invalid');
  const decipher = crypto.createDecipheriv('aes-256-gcm',key,Buffer.from(nonceBase64,'base64'));
  decipher.setAuthTag(packed.subarray(packed.length-16));
  return Buffer.concat([decipher.update(packed.subarray(0,-16)),decipher.final()]).toString('utf8');
}
async function supabase(path, token, options={}) {
  const response = await fetch(SUPABASE_URL + path, {
    ...options,
    headers: {
      apikey: SUPABASE_SERVICE_ROLE_KEY,
      Authorization: 'Bearer ' + SUPABASE_SERVICE_ROLE_KEY,
      'Content-Type': 'application/json',
      ...(options.headers||{})
    }
  });
  const body = await response.text();
  if (!response.ok) throw new Error('Supabase request failed ('+response.status+'): '+body.slice(0,300));
  return body ? JSON.parse(body) : null;
}
async function requireUser(request, reply) {
  const auth = request.headers.authorization || '';
  const match = auth.match(/^Bearer\s+(.+)$/i);
  if (!match) { reply.code(401).send({error:'AUTH_REQUIRED'}); return null; }
  const response = await fetch(SUPABASE_URL+'/auth/v1/user', {
    headers: { apikey: SUPABASE_SERVICE_ROLE_KEY, Authorization: 'Bearer '+match[1] }
  });
  if (!response.ok) { reply.code(401).send({error:'INVALID_SESSION'}); return null; }
  const user = await response.json();
  if (!user?.id) { reply.code(401).send({error:'INVALID_SESSION'}); return null; }
  return user;
}
function rpc(name, body) {
  return supabase('/rest/v1/rpc/'+name,null,{method:'POST',body:JSON.stringify(body)});
}
function newClient(session='') {
  return new TelegramClient(new StringSession(session),apiId,TELEGRAM_API_HASH,{
    connectionRetries: 3,
    useWSS: false,
    deviceModel: 'TelegramCore',
    appVersion: '1.0.0',
    systemVersion: 'Web'
  });
}
function errorCode(err) { return String(err?.errorMessage || err?.message || 'TELEGRAM_ERROR'); }
function cleanPending(userId) {
  const item=pending.get(userId);
  if (item && item.expiresAt < Date.now()) {
    item.client.disconnect().catch(()=>{});
    pending.delete(userId);
  }
}
async function persistSession(user, client, phone) {
  const me = await client.getMe();
  const session = client.session.save();
  const sealed = encrypt(session);
  await rpc('tc_save_telegram_session',{
    p_user_id:user.id,
    p_telegram_user_id: me.id?.toString() || null,
    p_phone_last4: phone.replace(/\D/g,'').slice(-4),
    p_encrypted_session_base64:sealed.encrypted,
    p_nonce_base64:sealed.nonce,
    p_key_version:1
  });
  const previous=liveClients.get(user.id);
  if(previous && previous!==client) await previous.disconnect().catch(()=>{});
  liveClients.set(user.id,client);
  pending.delete(user.id);
  return { connected:true, telegramUser:{id:me.id?.toString(), username:me.username||null, firstName:me.firstName||null, phoneLast4:phone.replace(/\D/g,'').slice(-4)} };
}

app.get('/health', async()=>({ok:true,service:'telegramcore-api',version:1}));
app.get('/v1/telegram/status', async(request,reply)=>{
  const user=await requireUser(request,reply); if(!user)return;
  try {
    const rows=await rpc('tc_get_telegram_session',{p_user_id:user.id});
    const row=rows?.[0];
    if(!row || row.connection_status!=='connected') return {connected:false};
    let client=liveClients.get(user.id);
    if(!client) {
      client=newClient(decrypt(row.encrypted_session_base64,row.nonce_base64));
      await client.connect();
      await client.getMe();
      liveClients.set(user.id,client);
    }
    return {connected:true,telegramUserId:String(row.telegram_user_id||''),phoneLast4:row.phone_last4||null};
  } catch(err) {
    request.log.error(err);
    await rpc('tc_set_telegram_status',{p_user_id:user.id,p_status:'error'}).catch(()=>{});
    return {connected:false,error:'TELEGRAM_SESSION_INVALID'};
  }
});
app.post('/v1/telegram/auth/start', async(request,reply)=>{
  const user=await requireUser(request,reply); if(!user)return;
  const phone=String(request.body?.phone||'').trim();
  if(!/^\+?[1-9]\d{7,14}$/.test(phone.replace(/[\s()-]/g,''))) return reply.code(400).send({error:'INVALID_PHONE'});
  const normalized=phone.replace(/[\s()-]/g,'');
  const old=pending.get(user.id); if(old) await old.client.disconnect().catch(()=>{});
  const client=newClient();
  try {
    await client.connect();
    const sent=await client.sendCode({apiId,apiHash:TELEGRAM_API_HASH},normalized);
    pending.set(user.id,{client,phone:normalized,phoneCodeHash:sent.phoneCodeHash,expiresAt:Date.now()+PENDING_TTL});
    return {status:'CODE_SENT',expiresIn:300};
  } catch(err) {
    await client.disconnect().catch(()=>{});
    request.log.warn({err:errorCode(err)},'Telegram send code failed');
    return reply.code(400).send({error:errorCode(err)});
  }
});
app.post('/v1/telegram/auth/verify', async(request,reply)=>{
  const user=await requireUser(request,reply); if(!user)return;
  cleanPending(user.id);
  const item=pending.get(user.id); if(!item)return reply.code(410).send({error:'AUTH_EXPIRED'});
  const code=String(request.body?.code||'').replace(/\s/g,'');
  if(!/^\d{4,8}$/.test(code))return reply.code(400).send({error:'INVALID_CODE'});
  try {
    await item.client.invoke(new Api.auth.SignIn({phoneNumber:item.phone,phoneCodeHash:item.phoneCodeHash,phoneCode:code}));
    const result=await persistSession(user,item.client,item.phone);
    return result;
  } catch(err) {
    if(errorCode(err).includes('SESSION_PASSWORD_NEEDED')) return {status:'PASSWORD_REQUIRED'};
    request.log.warn({err:errorCode(err)},'Telegram code verification failed');
    return reply.code(400).send({error:errorCode(err)});
  }
});
app.post('/v1/telegram/auth/password', async(request,reply)=>{
  const user=await requireUser(request,reply);
  if(!user)return;
  cleanPending(user.id);
  const item=pending.get(user.id); if(!item)return reply.code(410).send({error:'AUTH_EXPIRED'});
  const password=String(request.body?.password||'');
  if(!password || password.length>256)return reply.code(400).send({error:'INVALID_PASSWORD'});
  try {
    await item.client.signInWithPassword({apiId,apiHash:TELEGRAM_API_HASH},{password:async()=>password,onError:async(err)=>{throw err;}});
    return await persistSession(user,item.client,item.phone);
  } catch(err) {
    request.log.warn({err:errorCode(err)},'Telegram 2FA verification failed');
    return reply.code(400).send({error:errorCode(err)});
  }
});
app.delete('/v1/telegram/session', async(request,reply)=>{
  const user=await requireUser(request,reply); if(!user)return;
  const pendingItem=pending.get(user.id);
  if(pendingItem) { await pendingItem.client.disconnect().catch(()=>{}); pending.delete(user.id); }
  const live=liveClients.get(user.id);
  if(live) { await live.disconnect().catch(()=>{}); liveClients.delete(user.id); }
  await rpc('tc_delete_telegram_session',{p_user_id:user.id});
  return {connected:false};
});

const cleanup=setInterval(()=>{
  for(const [id,item] of pending) if(item.expiresAt<Date.now()){item.client.disconnect().catch(()=>{});pending.delete(id);}
},30000);
cleanup.unref();
app.addHook('onClose',async()=>{clearInterval(cleanup);for(const c of [...pending.values(),...liveClients.values()])await c.disconnect?.().catch(()=>{});});
await app.listen({port:Number(PORT),host:'0.0.0.0'});
