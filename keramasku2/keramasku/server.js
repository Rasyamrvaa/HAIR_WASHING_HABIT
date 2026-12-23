const http=require('http'),fs=require('fs'),path=require('path'),crypto=require('crypto'),push=require('web-push');
const FILE=path.join(__dirname,'db.json');
const db=fs.existsSync(FILE)?JSON.parse(fs.readFileSync(FILE)):{users:{},sessions:{},vapid:push.generateVAPIDKeys()};
const save=()=>{fs.writeFileSync(FILE+'.tmp',JSON.stringify(db));fs.renameSync(FILE+'.tmp',FILE)};
save();
push.setVapidDetails(process.env.CONTACT||'mailto:admin@example.com',db.vapid.publicKey,db.vapid.privateKey);
const hash=(p,salt)=>crypto.scryptSync(p,salt,64).toString('hex');
const day=s=>Date.parse(s)/864e5, iso=n=>new Date(n*864e5).toISOString().slice(0,10);
const local=tz=>{const p=Object.fromEntries(new Intl.DateTimeFormat('en-CA',{timeZone:tz,year:'numeric',month:'2-digit',day:'2-digit',hour:'2-digit',hourCycle:'h23'}).formatToParts(new Date()).map(x=>[x.type,x.value]));return{date:`${p.year}-${p.month}-${p.day}`,hour:+p.hour}};
const zone=t=>{try{local(t);return t}catch{return'Asia/Jakarta'}};
const next=u=>u.washes.length?iso(day(u.washes[u.washes.length-1])+2):u.start;
const view=u=>({name:u.name,washes:u.washes,start:u.start,hour:u.hour});
const send=async(u,body)=>{for(const s of [...u.subs])try{await push.sendNotification(s,JSON.stringify({title:'KeramasKu 🫧',body}))}catch(e){if([404,410].includes(e.statusCode))u.subs=u.subs.filter(x=>x!==s)}save()};
const tries={};

async function api(req,res,url){
  const out=(code,data,h={})=>{res.writeHead(code,{'Content-Type':'application/json',...h});res.end(JSON.stringify(data))};
  let b={};
  if(req.method==='POST'){
    if(!String(req.headers['content-type']).startsWith('application/json'))return out(415,{error:'Format tidak didukung'});
    let raw='';for await(const c of req){raw+=c;if(raw.length>1e4)return out(413,{error:'Data terlalu besar'})}
    try{b=JSON.parse(raw||'{}')||{}}catch{return out(400,{error:'Data tidak valid'})}
  }
  const sid=(req.headers.cookie||'').match(/sid=([a-f0-9]+)/)?.[1];
  const cookie=(v,age)=>({'Set-Cookie':`sid=${v}; HttpOnly; SameSite=Lax; Path=/; Max-Age=${age}${req.headers['x-forwarded-proto']==='https'?'; Secure':''}`});
  const login=(email,u)=>{const t=crypto.randomBytes(32).toString('hex');db.sessions[t]=email;save();out(200,view(u),cookie(t,2592000))};

  if(url==='/api/signup'||url==='/api/login'){
    const email=String(b.email||'').trim().toLowerCase(),pw=String(b.password||'');
    if(url==='/api/login'){
      const k=email+req.socket.remoteAddress,t=tries[k]&&Date.now()-tries[k].at<9e5?tries[k]:{n:0,at:Date.now()};
      if(t.n>=5)return out(429,{error:'Terlalu banyak percobaan. Coba lagi 15 menit.'});
      const u=Object.hasOwn(db.users,email)&&db.users[email];
      if(!u||hash(pw,u.salt)!==u.hash){t.n++;tries[k]=t;return out(401,{error:'Email atau kata sandi salah'})}
      delete tries[k];u.tz=zone(b.tz);return login(email,u);
    }
    const name=String(b.name||'').trim().slice(0,40);
    if(!name||!/^\S+@\S+\.\S+$/.test(email)||pw.length<8)return out(400,{error:'Lengkapi nama, email valid, dan sandi minimal 8 karakter'});
    if(Object.hasOwn(db.users,email))return out(409,{error:'Email sudah terdaftar. Silakan masuk.'});
    const salt=crypto.randomBytes(16).toString('hex'),tz=zone(b.tz);
    const start=/^\d{4}-\d\d-\d\d$/.test(b.start)&&!isNaN(day(b.start))?b.start:local(tz).date;
    const hour=Number.isInteger(+b.hour)&&+b.hour>=0&&+b.hour<24?+b.hour:7;
    return login(email,db.users[email]={name,salt,hash:hash(pw,salt),tz,start,hour,washes:[],subs:[]});
  }
  if(url==='/api/widget'){
    const k=new URL(req.url,'http://x').searchParams.get('k'),w=k&&Object.values(db.users).find(x=>x.wkey===k);
    if(!w)return out(401,{error:'Buat ulang widget'});
    const t=local(w.tz).date,n=next(w)>t?next(w):t;
    return out(200,{next:n,left:day(n)-day(t),done:w.washes.includes(t)});
  }
  const email=sid&&db.sessions[sid],u=email&&db.users[email];
  if(!u)return out(401,{error:'Silakan masuk dulu'});
  if(url==='/api/me')return out(200,view(u));
  if(url==='/api/key')return out(200,{key:db.vapid.publicKey});
  if(req.method!=='POST')return out(405,{error:'Metode salah'});
  if(url==='/api/logout'){u.subs=u.subs.filter(s=>s.endpoint!==b.endpoint);delete db.sessions[sid];save();return out(200,{},cookie('',0))}
  if(url==='/api/widgetkey'){u.wkey=crypto.randomBytes(24).toString('hex');save();return out(200,{key:u.wkey})}
  if(url==='/api/toggle'){
    const d=String(b.date);
    if(!/^\d{4}-\d\d-\d\d$/.test(d)||isNaN(day(d))||d>local(u.tz).date)return out(400,{error:'Tanggal itu belum bisa dicentang'});
    u.washes=u.washes.includes(d)?u.washes.filter(x=>x!==d):[...u.washes,d].sort();save();return out(200,view(u));
  }
  if(url==='/api/subscribe'){
    const s=b.subscription;
    if(!String(s?.endpoint).startsWith('https://'))return out(400,{error:'Langganan tidak valid'});
    for(const x of Object.values(db.users))x.subs=x.subs.filter(y=>y.endpoint!==s.endpoint);
    u.subs.push(s);save();send(u,'Notifikasi aktif. Kami akan mengingatkan jadwal keramasmu.');return out(200,{});
  }
  out(404,{error:'Tidak ditemukan'});
}

http.createServer((req,res)=>{
  const url=req.url.split('?')[0];
  if(url.startsWith('/api/'))return api(req,res,url).catch(e=>{console.error(e);res.writeHead(500);res.end('{"error":"Server bermasalah"}')});
  const files={'/sw.js':'text/javascript','/manifest.webmanifest':'application/manifest+json','/icon-192.png':'image/png','/icon-512.png':'image/png'};
  const known=Object.hasOwn(files,url),f=known?url.slice(1):'index.html';
  res.writeHead(200,{'Content-Type':known?files[url]:'text/html; charset=utf-8'});
  fs.createReadStream(path.join(__dirname,'public',f)).pipe(res);
}).listen(process.env.PORT||3000,()=>console.log('http://localhost:'+(process.env.PORT||3000)));

setInterval(()=>{for(const u of Object.values(db.users)){
  const now=local(u.tz);
  if(u.subs.length&&now.date>=next(u)&&now.hour>=u.hour&&u.notified!==now.date){u.notified=now.date;send(u,`Hai ${u.name}, hari ini waktunya keramas!`)}
}},6e4);
