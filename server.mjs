import http from 'node:http';
import fs from 'node:fs/promises';
import path from 'node:path';
import os from 'node:os';
import {randomBytes, randomInt, timingSafeEqual} from 'node:crypto';
import {constants} from 'node:fs';

const folder = await fs.realpath(process.argv[2] || process.env.SCREENSHOT_DIR || path.join(os.homedir(),'Pictures','Screenshots'));
if (!(await fs.stat(folder)).isDirectory()) throw Error('Screenshot path must be a directory');
const port = Number(process.env.PORT || 3000);
const pin = String(randomInt(100000,1000000));
const sessions = new Map(), attempts = new Map();
const mime = new Map([['.png','image/png'],['.jpg','image/jpeg'],['.jpeg','image/jpeg'],['.webp','image/webp'],['.gif','image/gif']]);
const ui = await fs.readFile(new URL('./public/index.html',import.meta.url));
const json = (res,status,data) => {res.writeHead(status,{'Content-Type':'application/json','Cache-Control':'no-store'});res.end(JSON.stringify(data));};
const auth = req => {const token = (req.headers.cookie||'').match(/(?:^|;\s*)sb=([a-f0-9]{64})(?:;|$)/)?.[1];return token && (sessions.get(token)||0)>Date.now();};
const valid = name => typeof name==='string' && name===path.basename(name) && !name.includes('\\') && mime.has(path.extname(name).toLowerCase());
setInterval(()=>{for(const [k,v] of sessions)if(v<Date.now())sessions.delete(k);for(const [k,v] of attempts)if(v.until<Date.now())attempts.delete(k);},60000).unref();

const server = http.createServer(async(req,res)=>{
 res.setHeader('X-Content-Type-Options','nosniff');res.setHeader('Referrer-Policy','no-referrer');res.setHeader('X-Frame-Options','DENY');
 try {
 const u=new URL(req.url,'http://localhost');
 if(req.method==='GET' && u.pathname==='/'){res.writeHead(200,{'Content-Type':'text/html; charset=utf-8','Cache-Control':'no-store'});return res.end(ui);}
 if(req.method==='POST' && u.pathname==='/api/pair'){
  if(req.headers.origin && req.headers.origin!=='http://'+req.headers.host)return json(res,403,{error:'Origin rejected'});
  const ip=req.socket.remoteAddress;let a=attempts.get(ip)||{count:0,until:Date.now()+60000};if(a.until<Date.now())a={count:0,until:Date.now()+60000};a.count++;attempts.set(ip,a);if(a.count>5)return json(res,429,{error:'Too many attempts. Try in a minute.'});
  let body='';for await(const chunk of req){body+=chunk;if(body.length>256)return json(res,413,{error:'Request too large'});}
  let supplied;try{supplied=String(JSON.parse(body).pin)}catch{return json(res,400,{error:'Invalid request'});}
  if(!/^\d{6}$/.test(supplied)||!timingSafeEqual(Buffer.from(supplied),Buffer.from(pin)))return json(res,401,{error:'Incorrect pairing code'});
  const token=randomBytes(32).toString('hex');sessions.set(token,Date.now()+86400000);res.setHeader('Set-Cookie','sb='+token+'; HttpOnly; SameSite=Strict; Path=/; Max-Age=86400');return json(res,200,{ok:true});
 }
 if(!auth(req))return json(res,401,{error:'Pair this device first'});
 if(req.method==='GET' && u.pathname==='/api/images'){
  const files=await fs.readdir(folder,{withFileTypes:true});
  const list=await Promise.all(files.filter(f=>f.isFile()&&valid(f.name)).map(async f=>{try{const stat=await fs.lstat(path.join(folder,f.name));return stat.isFile()?{name:f.name,size:stat.size,modified:stat.mtimeMs}:null;}catch{return null;}}));
  return json(res,200,list.filter(Boolean).sort((a,b)=>b.modified-a.modified));
 }
 if(req.method==='GET' && u.pathname==='/image'){
  const name=u.searchParams.get('name');if(!valid(name))return json(res,400,{error:'Invalid filename'});
  const p=path.join(folder,name);if(!(await fs.lstat(p)).isFile() || path.dirname(await fs.realpath(p))!==folder)return json(res,404,{error:'Not a regular image'});
  const handle=await fs.open(p,constants.O_RDONLY|(constants.O_NOFOLLOW||0));
  try{const stat=await handle.stat();if(!stat.isFile())return json(res,404,{error:'Not a regular file'});const contents=await handle.readFile();res.writeHead(200,{'Content-Type':mime.get(path.extname(name).toLowerCase()),'Cache-Control':'private, no-cache','Content-Length':contents.length});res.end(contents);}finally{await handle.close();}return;
 }
 return json(res,404,{error:'Not found'});
 }catch(e){if(!res.headersSent)return json(res,e.code==='ENOENT'?404:500,{error:'Unable to complete request'});res.destroy();}
});
server.listen(port,process.env.HOST||'0.0.0.0',()=>{console.log('SnapBridge | Pairing code: '+pin+'\nFolder: '+folder+'\nhttp://localhost:'+port);for(const a of Object.values(os.networkInterfaces()).flat())if(a?.family==='IPv4'&&!a.internal)console.log('Phone: http://'+a.address+':'+port);console.log('Trusted private Wi-Fi only; never expose to the internet.');});
