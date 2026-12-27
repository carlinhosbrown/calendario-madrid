const encoder = new TextEncoder();
const cookieName = '__Host-agenda-unlocked';
const sessionSeconds = 12 * 60 * 60;
const hex = bytes => Array.from(new Uint8Array(bytes), byte => byte.toString(16).padStart(2,'0')).join('');
const bytes = value => Uint8Array.from(value.match(/../g), pair => parseInt(pair,16));
const random = size => hex(crypto.getRandomValues(new Uint8Array(size)));

async function passwordHash(password, salt) {
  const key = await crypto.subtle.importKey('raw',encoder.encode(password),'PBKDF2',false,['deriveBits']);
  return hex(await crypto.subtle.deriveBits(
    {name:'PBKDF2',salt:bytes(salt),iterations:100000,hash:'SHA-256'},key,256));
}

async function sessionKey(lock, usage) {
  return crypto.subtle.importKey('raw',bytes(lock.session_key),{name:'HMAC',hash:'SHA-256'},false,[usage]);
}

async function unlocked(request, lock) {
  const cookie = request.headers.get('Cookie')?.split(/;\s*/).find(part=>part.startsWith(cookieName+'='));
  const match = cookie?.slice(cookieName.length+1).match(/^(\d{10})\.([0-9a-f]{64})$/);
  return Boolean(match && Number(match[1])>Math.floor(Date.now()/1000) &&
    await crypto.subtle.verify('HMAC',await sessionKey(lock,'verify'),bytes(match[2]),encoder.encode(match[1])));
}

function lockPage(setup, message='', status=200) {
  const title = setup?'Crea tu contraseña':'Desbloquea tu agenda';
  const hint = setup?'Elige una contraseña de al menos 12 caracteres. La usarás después de iniciar sesión con ChatGPT.':'Introduce la contraseña de Agenda Madrid.';
  const confirm = setup?'<label>Repite la contraseña<input type="password" name="repeat" required minlength="12" maxlength="128" autocomplete="new-password"></label>':'';
  const html = `<!doctype html><html lang="es"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><title>Agenda Madrid · ${title}</title>
<style>body{margin:0;background:#fbfaf6;color:#252432;font:16px system-ui;display:grid;min-height:100vh;place-items:center}
main{width:min(390px,calc(100% - 80px));background:#fff;border:1px solid #eae6e0;border-radius:18px;padding:26px}
small{color:#5c41ad;font-weight:700}h1{font:32px Georgia;margin:10px 0}p{line-height:1.5}label{display:block;margin:14px 0;font-weight:600}
input{display:block;box-sizing:border-box;width:100%;padding:10px;margin-top:5px;border:1px solid #bdb7c6;border-radius:8px;font:inherit}
button{background:#5c41ad;color:#fff;border:0;border-radius:8px;padding:10px 16px;font:inherit;font-weight:700;cursor:pointer}.error{color:#9c2544}</style>
</head><body><main><small>AGENDA MADRID</small><h1>${title}</h1><p>${hint}</p>
${message?'<p class="error" role="alert">'+message+'</p>':''}
<form action="/unlock" method="post"><label>Contraseña<input type="password" name="password" required minlength="12" maxlength="128" autocomplete="${setup?'new-password':'current-password'}"></label>
${confirm}<button>${setup?'Guardar contraseña':'Entrar'}</button></form></main></body></html>`;
  return new Response(html,{status,headers:{'Content-Type':'text/html; charset=utf-8','Cache-Control':'private, no-store','Referrer-Policy':'no-referrer'}});
}

async function passwordGate(request, env, path) {
  const owner = request.headers.get('oai-authenticated-user-id');
  if (!owner) {
    if (path === '/') return Response.redirect(new URL('/signin-with-chatgpt?return_to=%2F',request.url));
    return new Response('Inicia sesión con ChatGPT.',{status:401});
  }

  let lock = await env.DB.prepare('SELECT * FROM agenda_lock WHERE owner=?').bind(owner).first();
  if (path !== '/unlock') {
    if (lock && await unlocked(request,lock)) return null;
    return path === '/' ? lockPage(!lock) : new Response('Vuelve a abrir la agenda para desbloquearla.',{status:401});
  }

  if (request.method !== 'POST' || request.headers.get('Origin') !== new URL(request.url).origin)
    return new Response('Solicitud no permitida.',{status:403});
  if (!request.headers.get('Content-Type')?.startsWith('application/x-www-form-urlencoded'))
    return new Response('Formato no permitido.',{status:415});
  const form = await request.formData();
  const password = form.get('password');
  if (typeof password !== 'string' || password.length<12 || password.length>128)
    return lockPage(!lock,'Escribe una contraseña de entre 12 y 128 caracteres.',400);
  if (!lock) {
    if (password !== form.get('repeat')) return lockPage(true,'Las contraseñas no coinciden.',400);
    const salt = random(16);
    lock = {session_key:random(32)};
    const result = await env.DB.prepare('INSERT INTO agenda_lock (owner,salt,password_hash,session_key) VALUES (?,?,?,?) ON CONFLICT(owner) DO NOTHING')
      .bind(owner,salt,await passwordHash(password,salt),lock.session_key).run();
    if (!result.meta.changes) return lockPage(false,'Ya existe una contraseña. Introduce la que configuraste.',409);
  } else {
    const window = Math.floor(Date.now()/900000);
    const attempt = await env.DB.prepare(`UPDATE agenda_lock SET
      attempts=CASE WHEN attempt_window=? THEN attempts+1 ELSE 1 END,attempt_window=?
      WHERE owner=? AND (attempt_window<>? OR attempts<10) RETURNING attempts`)
      .bind(window,window,owner,window).first();
    if (!attempt) return lockPage(false,'Demasiados intentos. Vuelve a probar en unos minutos.',429);
    const hash = await passwordHash(password,lock.salt);
    let difference = 0;
    for (let i=0;i<hash.length;i++) difference |= hash.charCodeAt(i)^lock.password_hash.charCodeAt(i);
    if (difference) return lockPage(false,'La contraseña es incorrecta.',401);
  }

  return issueSession(lock);
}

async function issueSession(lock) {
  const expires = String(Math.floor(Date.now()/1000)+sessionSeconds);
  const signature = hex(await crypto.subtle.sign('HMAC',await sessionKey(lock,'sign'),encoder.encode(expires)));
  return new Response(null,{status:303,headers:{
    Location:'/', 'Cache-Control':'private, no-store',
    'Set-Cookie':cookieName+'='+expires+'.'+signature+'; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age='+sessionSeconds
  }});
}
