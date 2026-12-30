/* Лайки и комментарии к рилсам: Cloudflare Pages + база D1 (привязка DB).
   Удаление комментария: сайт с ?admin=КЛЮЧ, ключ лежит в таблице conf базы. Кто смотрит сайт, видит только имя, текст и дату. */
const J=(a,s=200,h={})=>new Response(JSON.stringify(a),{status:s,headers:{'Content-Type':'application/json; charset=utf-8','Cache-Control':'no-store','X-Content-Type-Options':'nosniff',...h}});
const hex=n=>[...crypto.getRandomValues(new Uint8Array(n))].map(b=>b.toString(16).padStart(2,'0')).join('');
const sha=async s=>[...new Uint8Array(await crypto.subtle.digest('SHA-256',new TextEncoder().encode(s)))].map(b=>b.toString(16).padStart(2,'0')).join('');
let conf=null;
async function init(db){if(conf)return conf;
 await db.batch(['CREATE TABLE IF NOT EXISTS conf(k TEXT PRIMARY KEY, v TEXT)','CREATE TABLE IF NOT EXISTS likes(k TEXT, u TEXT, ip TEXT, t INTEGER, PRIMARY KEY(k,u))','CREATE TABLE IF NOT EXISTS comments(id INTEGER PRIMARY KEY AUTOINCREMENT, k TEXT, u TEXT, ip TEXT, name TEXT, body TEXT, t INTEGER)','CREATE INDEX IF NOT EXISTS ck ON comments(k,id)'].map(s=>db.prepare(s)));
 await db.batch([db.prepare('INSERT OR IGNORE INTO conf VALUES(?,?)').bind('admin',hex(12)),db.prepare('INSERT OR IGNORE INTO conf VALUES(?,?)').bind('salt',hex(16))]);
 const {results}=await db.prepare('SELECT k,v FROM conf').all();return conf=Object.fromEntries(results.map(r=>[r.k,r.v]))}
const RE=/^r(0[1-9]|[123]\d|4[0-2])$/;
export async function onRequest({request:rq,env}){const db=env.DB;if(!db)return J({error:'storage'},503);
 try{const C=await init(db),url=new URL(rq.url),val=async(s,...a)=>Object.values(await db.prepare(s).bind(...a).first()||{x:0})[0];
  let uid=(rq.headers.get('Cookie')||'').match(/(?:^|;\s*)iy_u=([a-f0-9]{32})(?:;|$)/)?.[1]||'',ck={};
  const one=async k=>({k,likes:await val('SELECT COUNT(*) FROM likes WHERE k=?',k),me:!!uid&&!!await val('SELECT COUNT(*) FROM likes WHERE k=? AND u=?',k,uid),n:await val('SELECT COUNT(*) FROM comments WHERE k=?',k)});
  if(rq.method==='GET'){const k=url.searchParams.get('k')||'';if(!k)return J({ok:1});if(!RE.test(k))return J({error:'reel'},404);const r=await one(k);r.list=(await db.prepare('SELECT id,name,body,t FROM comments WHERE k=? ORDER BY id DESC LIMIT 200').bind(k).all()).results;return J(r)}
  if(rq.method!=='POST')return J({error:'method'},405);
  if(rq.headers.get('Origin')!==url.origin||!(rq.headers.get('Content-Type')||'').toLowerCase().startsWith('application/json'))return J({error:'origin'},403);
  const raw=await rq.text();if(raw.length>8000)return J({error:'data'},400);let d;try{d=JSON.parse(raw)}catch(e){}if(!d||typeof d!=='object')return J({error:'data'},400);
  if(d.act==='del'){if(typeof d.key!=='string'||await sha(d.key)!==await sha(C.admin))return J({error:'key'},403);await db.prepare('DELETE FROM comments WHERE id=?').bind(+d.id||0).run();return J({ok:1})}
  const k=typeof d.k==='string'?d.k:'';if(!RE.test(k))return J({error:'reel'},404);
  if(!uid){uid=hex(16);ck={'Set-Cookie':`iy_u=${uid}; Max-Age=31536000; Path=/; HttpOnly; SameSite=Lax${url.protocol==='https:'?'; Secure':''}`}}
  const ip=(await sha(C.salt+(rq.headers.get('CF-Connecting-IP')||''))).slice(0,20),now=Math.floor(Date.now()/1000);
  if(d.act==='like'){if(d.on){if(await val('SELECT COUNT(*) FROM likes WHERE k=? AND ip=?',k,ip)>=20)return J({error:'limit'},429);await db.prepare('INSERT OR IGNORE INTO likes VALUES(?,?,?,?)').bind(k,uid,ip,now).run()}else await db.prepare('DELETE FROM likes WHERE k=? AND u=?').bind(k,uid).run();return J(await one(k),200,ck)}
  if(d.act==='say'){if(d.site)return J({error:'data'},400);const cl=(s,n)=>typeof s==='string'?[...s.replace(/[\p{C}\s]+/gu,' ').trim()].slice(0,n).join(''):'',name=cl(d.name,40),body=cl(d.body,500);
   if(!name||!body)return J({error:'empty'},400);if(/https?:|www\.|(^|[^\p{L}\p{N}_])t\.me\/|<a(?![\p{L}\p{N}_])/iu.test(name+' '+body))return J({error:'link'},400);
   if(await val('SELECT COUNT(*) FROM comments WHERE ip=? AND t>?',ip,now-600)>=5)return J({error:'limit'},429);if(await val('SELECT COUNT(*) FROM comments WHERE k=? AND u=? AND body=?',k,uid,body))return J({error:'same'},400);
   await db.prepare('INSERT INTO comments(k,u,ip,name,body,t) VALUES(?,?,?,?,?,?)').bind(k,uid,ip,name,body,now).run();return J({ok:1},200,ck)}
  return J({error:'act'},400)}catch(e){return J({error:'server'},500)}}
