const encoder = new TextEncoder();const encoder = new TextEncoder();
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

  const expires = String(Math.floor(Date.now()/1000)+sessionSeconds);
  const signature = hex(await crypto.subtle.sign('HMAC',await sessionKey(lock,'sign'),encoder.encode(expires)));
  return new Response(null,{status:303,headers:{
    Location:'/', 'Cache-Control':'private, no-store',
    'Set-Cookie':cookieName+'='+expires+'.'+signature+'; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age='+sessionSeconds
  }});
}

const defaultHabits = [
  {id:'water',title:'Beber agua'},
  {id:'exercise',title:'Hacer ejercicio'},
  {id:'food',title:'Comer bien'}
];

async function habits(request, env) {
  const owner = request.headers.get('oai-authenticated-user-id');
  if (!owner) return new Response('Inicia sesión.',{status:401});
  const {results:custom} = await env.DB.prepare('SELECT id,title FROM habits WHERE owner=? ORDER BY title,id').bind(owner).all();
  const definitions = [...defaultHabits,...custom];
  if (request.method === 'GET') {
    const {results:days} = await env.DB.prepare('SELECT habit_id,day FROM habit_days WHERE owner=? ORDER BY day,habit_id').bind(owner).all();
    return Response.json({definitions,days});
  }
  if (request.method !== 'POST' || request.headers.get('Origin') !== new URL(request.url).origin)
    return new Response('Solicitud no permitida.',{status:403});
  const data = await request.json();
  if (data.action === 'create') {
    if (typeof data.id !== 'string' || !/^[a-f0-9-]{36}$/.test(data.id) ||
        typeof data.title !== 'string' || !data.title.trim() || data.title.length>80)
      return new Response('Revisa el nombre del hábito.',{status:400});
    await env.DB.prepare('INSERT INTO habits (owner,id,title) VALUES (?,?,?) ON CONFLICT(owner,id) DO NOTHING')
      .bind(owner,data.id,data.title.trim()).run();
  } else if (data.action === 'check') {
    const today = new Intl.DateTimeFormat('sv-SE',{timeZone:'Europe/Madrid'}).format(new Date());
    if (!definitions.some(habit=>habit.id===data.id) || typeof data.done !== 'boolean' ||
        typeof data.day !== 'string' || !/^\d{4}-\d{2}-\d{2}$/.test(data.day) ||
        !Number.isFinite(Date.parse(data.day)) || new Date(data.day).toISOString().slice(0,10)!==data.day ||
        data.day>today)
      return new Response('Selecciona un hábito y una fecha válidos hasta hoy.',{status:400});
    if (data.done) {
      await env.DB.prepare('INSERT INTO habit_days (owner,habit_id,day) VALUES (?,?,?) ON CONFLICT(owner,habit_id,day) DO NOTHING')
        .bind(owner,data.id,data.day).run();
    } else {
      await env.DB.prepare('DELETE FROM habit_days WHERE owner=? AND habit_id=? AND day=?')
        .bind(owner,data.id,data.day).run();
    }
  } else return new Response('Acción no válida.',{status:400});
  return Response.json({ok:true});
}

async function entries(request, env) {
  const owner = request.headers.get('oai-authenticated-user-id');
  if (!owner) return new Response('Inicia sesión con ChatGPT.', {status:401});
  if (request.method === 'GET') {
    const {results} = await env.DB.prepare('SELECT id,day,title,kind,body FROM entries WHERE owner=? ORDER BY day,id').bind(owner).all();
    return Response.json(results);
  }
  if (request.method !== 'POST' || request.headers.get('Origin') !== new URL(request.url).origin)
    return new Response('Solicitud no permitida.', {status:403});
  const {id,day,title,kind,body,remove} = await request.json();
  if (typeof id !== 'string' || !/^[a-f0-9-]{36}$/.test(id)) return new Response('Identificador no válido.', {status:400});
  if (remove === true) {
    await env.DB.prepare('DELETE FROM entries WHERE owner=? AND id=?').bind(owner,id).run();
  } else {
    if (typeof day !== 'string' || !/^\d{4}-\d{2}-\d{2}$/.test(day) ||
        typeof title !== 'string' || !title.trim() || title.length > 100 ||
        typeof body !== 'string' || body.length > 4000 || !['Nota','Recordatorio'].includes(kind))
      return new Response('Revisa los campos.', {status:400});
    await env.DB.prepare(`INSERT INTO entries (owner,id,day,title,kind,body) VALUES (?,?,?,?,?,?)
      ON CONFLICT(owner,id) DO UPDATE SET day=excluded.day,title=excluded.title,kind=excluded.kind,body=excluded.body`)
      .bind(owner,id,day,title.trim(),kind,body).run();
  }
  return Response.json({ok:true});
}
export default {
  async fetch(request,env) {
    const path = new URL(request.url).pathname;
    if (!['/','/unlock','/api/entries','/api/habits'].includes(path)) return new Response('Página no encontrada.',{status:404});
    try {
      const blocked = await passwordGate(request,env,path);
      if (blocked) return blocked;
      const response = path === '/'
        ? new Response(page,{headers:{'Content-Type':'text/html; charset=utf-8'}})
        : path === '/api/habits' ? await habits(request,env) : await entries(request,env);
      response.headers.set('Cache-Control','private, no-store');
      return response;
    } catch (error) {
      console.error(error);
      return new Response('No se pudo sincronizar. Inténtalo de nuevo.',{status:500});
    }
  }
};

const page = "<!doctype html>\n<html lang=\"es\">\n<head>\n<meta charset=\"utf-8\">\n<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n<title>Agenda Madrid</title>\n<style>\n:root{color-scheme:light;--paper:#fbfaf6;--ink:#252432;--muted:#666273;--line:#eae6e0;--accent:#5c41ad;--pale:#eee8fc}\n*{box-sizing:border-box}body{margin:0;background:var(--paper);color:var(--ink);font:15px system-ui,sans-serif}button,input,select,textarea{font:inherit}button{cursor:pointer;color:inherit}button:focus-visible,a:focus-visible,input:focus-visible,textarea:focus-visible,select:focus-visible{outline:3px solid #9476db;outline-offset:2px}\nheader{background:#fff;border-bottom:1px solid var(--line)}.bar,main{max-width:1240px;margin:auto;padding-inline:clamp(12px,4vw,48px)}.bar{min-height:69px;display:flex;align-items:center;justify-content:space-between;gap:12px}.brand{display:flex;align-items:center;gap:10px;font-weight:750}.logo{display:grid;place-items:center;background:var(--accent);color:white;width:35px;height:35px;border-radius:10px}.status{color:var(--muted);font-size:12px;text-align:right}\nmain{padding-block:38px}.kicker{color:var(--accent);font-weight:750;font-size:11px;letter-spacing:.15em;text-transform:uppercase}h1,h2{font-family:Georgia,serif;font-weight:500;margin:0}h1{font-size:clamp(38px,6vw,62px);letter-spacing:-.045em;margin:7px 0}h2{font-size:clamp(23px,3vw,33px);text-transform:capitalize}.intro{color:var(--muted);margin:0 0 25px}.top,.controls,.tabs,.legend{display:flex;align-items:center;gap:8px;flex-wrap:wrap}.top,.controls{justify-content:space-between}.tabs{padding:4px;background:#eeebe5;border-radius:12px}.tabs button,.plain,.primary{border:0;border-radius:8px;padding:9px 13px;background:transparent}.tabs button[aria-pressed=true],.plain{background:#fff;box-shadow:0 1px 3px #25243218}.primary{background:var(--accent);color:#fff;font-weight:700}.workspace{display:flex;gap:18px;align-items:start;margin-top:18px}.surface,aside{background:white;border:1px solid var(--line);border-radius:17px;overflow:hidden}.surface{flex:1;min-width:0}.controls{padding:18px}.grid{display:grid;grid-template-columns:repeat(7,minmax(0,1fr))}.weekday{text-align:center;background:#f7f5f1;color:var(--muted);padding:11px 0;font-size:12px;font-weight:700}.day{border:0;border-right:1px solid var(--line);border-bottom:1px solid var(--line);min-height:91px;background:white;text-align:left;display:flex;flex-direction:column;align-items:start;padding:7px;gap:5px;min-width:0}.day:nth-child(7n){border-right:0}.day:hover,.day[aria-pressed=true]{background:var(--pale)}.day.other{background:#f8f7f3;color:#706d76}.number{display:grid;place-items:center;width:25px;height:25px;font-weight:650;font-size:13px}.today .number{background:var(--accent);border-radius:50%;color:white}.pill{display:block;max-width:100%;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;border-radius:5px;padding:3px 6px;font-size:11px;font-weight:650;background:var(--pale);color:#4d338f}.nacional{background:#fae9dd;color:#913c16}.regional{background:#e3f3ee;color:#1f6654}.local{background:#fae6ed;color:#8c3656}.legend{padding:13px 16px}.legend a{margin-left:auto;font-size:12px;color:var(--accent)}.coverage{color:var(--muted);padding:0 16px;font-size:12px}\naside{width:310px;flex:none;padding:18px;position:sticky;top:12px}aside .controls{padding:0 0 12px}aside h2{font-size:25px}label{display:block;font-weight:650;margin:10px 0}input,textarea,select{width:100%;border:1px solid #d8d1df;border-radius:8px;background:#fff;padding:9px;margin-top:4px;color:var(--ink)}textarea{min-height:85px;resize:vertical}.entry,.agenda-row{background:#faf8fe;border:1px solid var(--line);border-radius:10px;padding:10px;margin:8px 0;overflow-wrap:anywhere}.entry p{white-space:pre-wrap;margin:6px 0}.agenda{padding:0 18px 15px}.agenda-row{width:100%;display:flex;align-items:center;gap:12px;text-align:left}.date-badge{flex:0 0 56px;text-align:center;font-size:12px;color:var(--accent);font-weight:700}.agenda-row .pill{margin-top:4px;width:max-content}.error{color:#a02343}.hint{font-size:12px;color:var(--muted)}[hidden]{display:none!important}\n@media(max-width:860px){aside{position:fixed;inset:0 0 0 auto;width:min(100%,340px);z-index:2;border-radius:15px 0 0 15px;overflow:auto;box-shadow:0 0 0 100vmax #19122655}}@media(max-width:600px){main{padding-block:22px}.controls{padding:12px}.day{padding:3px;min-height:65px}.day .pill{font-size:9px;padding:2px 3px}.number{width:22px;height:22px}}\n\n.habit-content{padding:0 18px 22px}.habit-card{border:1px solid var(--line);border-radius:12px;padding:16px;margin:12px 0}.habit-heading{display:flex;justify-content:space-between;align-items:center;gap:12px;margin-bottom:12px}.habit-heading strong{font-size:16px}.habit-days{display:grid;grid-template-columns:repeat(7,minmax(0,1fr));gap:6px}.habit-check{display:flex;flex-direction:column;align-items:center;gap:5px;border:1px solid #d8d1df;background:white;border-radius:8px;padding:9px 2px;font-size:14px}.habit-check[aria-pressed=true]{background:var(--pale);border-color:var(--accent);color:var(--accent)}.habit-check:disabled{opacity:.5;cursor:default}.habit-add{display:flex;align-items:center;gap:10px}.habit-add input{margin:0}.habit-add button{flex:none}.habit-progress{font-size:14px;color:var(--muted)}.habit-card progress{width:100%;height:7px;accent-color:var(--accent);margin-bottom:10px}\n</style>\n</head>\n<body>\n<header><div class=\"bar\"><div class=\"brand\"><span class=\"logo\" aria-hidden=\"true\"><svg width=\"20\" height=\"20\" viewBox=\"0 0 24 24\" fill=\"none\" stroke=\"currentColor\" stroke-width=\"1.7\"><rect x=\"3\" y=\"5\" width=\"18\" height=\"16\" rx=\"3\"/><path d=\"M7 3v5m10-5v5M3 11h18m-13 5h3m2 0h3\"/></svg></span> Agenda Madrid</div><div id=\"status\" class=\"status\" role=\"status\">Conectando…</div></div></header>\n<main>\n<div class=\"kicker\">Tu agenda personal · Madrid</div><h1>Mi calendario</h1><p class=\"intro\">Tus notas, recordatorios y festivos en un mismo lugar.</p>\n<div class=\"top\"><nav class=\"tabs\" aria-label=\"Vistas\"><button id=\"agendaTab\" aria-pressed=\"true\">Próximos eventos</button><button id=\"calendarTab\" aria-pressed=\"false\">Calendario</button><button id=\"habitsTab\" aria-pressed=\"false\">Hábitos</button></nav><button id=\"addToday\" class=\"primary\">＋ Nueva nota</button></div>\n<div class=\"workspace\">\n<section class=\"surface\" aria-label=\"Vista de la agenda\">\n<div id=\"calendar\" hidden><div class=\"controls\"><h2 id=\"month\"></h2><div><button id=\"prev\" class=\"plain\" aria-label=\"Mes anterior\">‹</button> <button id=\"todayBtn\" class=\"plain\">Hoy</button> <button id=\"next\" class=\"plain\" aria-label=\"Mes siguiente\">›</button></div></div><div class=\"grid\" id=\"grid\"></div>\n<div class=\"legend\"><span class=\"pill nacional\">España</span><span class=\"pill regional\">Comunidad de Madrid</span><span class=\"pill local\">Madrid capital</span><a href=\"https://www.comunidad.madrid/empleo/calendario-laboral-comunidad-madrid-municipios\" target=\"_blank\" rel=\"noopener\">Fuente oficial ↗</a></div><p class=\"coverage\">Festivos oficiales cargados para 2026 y 2027.</p></div>\n<div id=\"agenda\"><div class=\"controls\"><h2>Próximos eventos</h2></div><div id=\"upcoming\" class=\"agenda\"></div></div>\n<div id=\"habits\" hidden>\n<div class=\"controls\"><div><h2>Mis hábitos</h2><p class=\"hint\">Marca cada día lo que has conseguido.</p></div><div><button id=\"habitPrev\" class=\"plain\" aria-label=\"Semana anterior\">‹</button> <button id=\"habitToday\" class=\"plain\">Esta semana</button> <button id=\"habitNext\" class=\"plain\" aria-label=\"Semana siguiente\">›</button></div></div>\n<div class=\"habit-content\"><p id=\"habitWeek\"></p><p id=\"habitFeedback\" role=\"status\" class=\"hint\">Cargando hábitos…</p><div id=\"habitList\"></div>\n<form id=\"habitForm\"><label for=\"habitName\">Añadir un hábito</label><div class=\"habit-add\"><input id=\"habitName\" required maxlength=\"80\" placeholder=\"Por ejemplo, leer o dormir bien\"><button class=\"primary\" id=\"habitCreate\">Añadir</button></div></form></div></div>\n</section>\n<aside id=\"panel\" hidden aria-labelledby=\"selectedLabel\"><div class=\"controls\"><div><div class=\"kicker\">Detalle del día</div><h2 id=\"selectedLabel\"></h2></div><button id=\"close\" class=\"plain\" aria-label=\"Cerrar panel\">×</button></div><div id=\"daily\"></div>\n<form id=\"form\"><label>Título<input name=\"title\" required maxlength=\"100\" placeholder=\"¿Qué quieres recordar?\"></label><label>Tipo<select name=\"kind\"><option>Nota</option><option>Recordatorio</option></select></label><label>Detalles<textarea name=\"body\" maxlength=\"4000\" placeholder=\"Añade más información…\"></textarea></label>\n<button class=\"primary\" id=\"save\">Guardar</button> <button type=\"button\" class=\"plain\" id=\"cancelEdit\" hidden>Cancelar edición</button><p id=\"feedback\" class=\"hint\" role=\"status\"></p></form></aside>\n</div>\n</main>\n<script>\nconst holidayYears = {\n  2026: [['01-01','Año Nuevo'],['01-06','Reyes'],['04-02','Jueves Santo','regional'],['04-03','Viernes Santo'],['05-01','Fiesta del Trabajo'],['05-02','Día de la Comunidad de Madrid','regional'],['05-15','San Isidro','local'],['08-15','Asunción de la Virgen'],['10-12','Fiesta Nacional de España'],['11-02','Todos los Santos (traslado)'],['11-09','La Almudena','local'],['12-07','Día de la Constitución (traslado)'],['12-08','Inmaculada Concepción'],['12-25','Navidad']],\n  2027: [['01-01','Año Nuevo'],['01-06','Reyes'],['03-19','San José','regional'],['03-25','Jueves Santo','regional'],['03-26','Viernes Santo'],['05-01','Fiesta del Trabajo'],['05-15','San Isidro','local'],['08-16','Asunción de la Virgen (traslado)'],['10-12','Fiesta Nacional de España'],['11-01','Todos los Santos'],['11-09','La Almudena','local'],['12-06','Día de la Constitución'],['12-08','Inmaculada Concepción'],['12-25','Navidad']]\n};\nconst kinds = {nacional:'España',regional:'Comunidad de Madrid',local:'Madrid capital'};\nconst holidays = Object.entries(holidayYears).flatMap(([year,items]) =>\n  items.map(([date,title,scope='nacional']) => ({day:year+'-'+date,title,scope,kind:kinds[scope]})));\nconst $ = id => document.getElementById(id);\nconst make = (tag,label='',className='') => {\n  const el=document.createElement(tag);\n  el.textContent=label;\n  el.className=className;\n  return el;\n};\nconst dateKey = date => [date.getUTCFullYear(),date.getUTCMonth()+1,date.getUTCDate()].map(n=>String(n).padStart(2,'0')).join('-');\nconst asDate = day => new Date(day+'T00:00:00Z');\nconst madridToday = () => new Intl.DateTimeFormat('sv-SE',{timeZone:'Europe/Madrid'}).format(new Date());\nconst format = (date,opts) => date.toLocaleDateString('es-ES',{...opts,timeZone:'UTC'});\nconst civil = (year,month,day) => new Date(Date.UTC(year,month,day));\nlet view=asDate(madridToday()), selected=null, notes=[], editId=null, busy=false, syncing=false;\nlet returnFocus;\nconst form=$('form');\nconst events=()=>[...holidays,...notes];\nfunction renderCalendar(){\n  const year=view.getUTCFullYear(), month=view.getUTCMonth();\n  $('month').textContent=format(view,{month:'long',year:'numeric'});\n  const first=civil(year,month,1), offset=(first.getUTCDay()+6)%7;\n  const days=civil(year,month+1,0).getUTCDate();\n  const items=events();\n  const cells=['Lun','Mar','Mié','Jue','Vie','Sáb','Dom'].map(day=>make('div',day,'weekday'));\n  for(let i=0;i<Math.ceil((offset+days)/7)*7;i++){\n    const date=civil(year,month,1-offset+i), key=dateKey(date);\n    const button=make('button','','day'+(date.getUTCMonth()!==month?' other':'')+(key===madridToday()?' today':''));\n    button.dataset.day=key;\n    button.setAttribute('aria-pressed',String(key===selected));\n    button.setAttribute('aria-label',format(date,{dateStyle:'full'}));\n    button.append(make('span',date.getUTCDate(),'number'));\n    const entries=items.filter(item=>item.day===key);\n    entries.slice(0,2).forEach(item=>button.append(make('span',item.title,'pill '+(item.scope||''))));\n    if(entries.length>2) button.append(make('span','+'+(entries.length-2),'hint'));\n    button.onclick=()=>openDay(key,button);\n    cells.push(button);\n  }\n  $('grid').replaceChildren(...cells);\n}\nfunction renderAgenda(){\n  const upcoming=events().filter(item=>item.day>=madridToday()).sort((a,b)=>a.day.localeCompare(b.day));\n  $('upcoming').replaceChildren(...upcoming.map(item=>{\n    const row=make('button','','agenda-row');\n    const desc=make('div');\n    desc.append(make('strong',item.title),make('span',item.kind,'pill '+(item.scope||'')));\n    row.append(make('span',format(asDate(item.day),{day:'numeric',month:'short',year:'numeric'}),'date-badge'),desc);\n    row.onclick=()=>openDay(item.day,row);\n    return row;\n  }));\n  if(!upcoming.length) $('upcoming').append(make('p','No hay eventos próximos.','hint'));\n}\nfunction renderDaily(){\n  $('daily').replaceChildren();\n  if(!selected)return;\n  for(const item of events().filter(item=>item.day===selected)){\n    const card=make('div','','entry');\n    card.append(make('span',item.kind,'pill '+(item.scope||'')),make('p',item.title));\n    if(item.body)card.append(make('p',item.body,'hint'));\n    if(item.id){\n      const edit=make('button','Editar','plain'), remove=make('button','Eliminar','plain');\n      edit.onclick=()=>{\n        if(busy)return;\n        editId=item.id;\n        for(const key of ['title','kind','body'])form.elements[key].value=item[key];\n        $('cancelEdit').hidden=false;\n        form.elements.title.focus();\n      };\n      remove.onclick=()=>{if(!busy && confirm('¿Eliminar «'+item.title+'»?')) mutate({id:item.id,remove:true});};\n      card.append(edit,' ',remove);\n    }\n    $('daily').append(card);\n  }\n}\nfunction resetForm(){\n  editId=null;\n  form.reset();\n  $('cancelEdit').hidden=true;\n  $('feedback').textContent='';\n}\nfunction openDay(day,trigger){\n  if(busy)return;\n  if(selected!==day)resetForm();\n  returnFocus=trigger;\n  selected=day;\n  $('selectedLabel').textContent=format(asDate(day),{weekday:'long',day:'numeric',month:'long',year:'numeric'});\n  $('panel').hidden=false;\n  renderDaily();\n  document.querySelectorAll('.day').forEach(button=>button.setAttribute('aria-pressed',String(button.dataset.day===day)));\n  $('close').focus();\n}\nfunction closePanel(){\n  if(busy || !selected)return;\n  const old=selected;\n  selected=null;\n  resetForm();\n  $('panel').hidden=true;\n  const button=document.querySelector('.day[data-day=\"'+old+'\"]');\n  if(button)button.setAttribute('aria-pressed','false');\n  (returnFocus?.isConnected?returnFocus:(!$('calendar').hidden&&button)||$('addToday')).focus();\n}\nasync function refresh(){\n  if(syncing||busy)return;\n  syncing=true;\n  try{\n    const response=await fetch('/api/entries');\n    if(response.status===401){\n      const link=make('a','Desbloquea la agenda para sincronizar');\n      link.href='/';\n      $('status').replaceChildren(link);\n      return;\n    }\n    if(!response.ok)throw new Error();\n    const next=await response.json();\n    $('status').textContent='● Sincronizado · Madrid';\n    if(!busy && JSON.stringify(next)!==JSON.stringify(notes)){\n      notes=next;\n      renderCalendar();renderAgenda();renderDaily();\n    }\n  }catch{\n    $('status').textContent='Sin conexión con la agenda';\n  }finally{syncing=false;}\n}\nasync function mutate(payload){\n  if(busy)return;\n  busy=true;\n  for(const el of form.elements)el.disabled=true;\n  $('feedback').textContent='Guardando…';\n  try{\n    const response=await fetch('/api/entries',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(payload)});\n    if(!response.ok)throw new Error(await response.text());\n    notes=notes.filter(item=>item.id!==payload.id);\n    if(!payload.remove)notes.push(payload);\n    if(!payload.remove || editId===payload.id)resetForm();\n    $('feedback').textContent=payload.remove?'Eliminado':'Guardado en tu agenda';\n    renderCalendar();renderAgenda();renderDaily();\n  }catch(error){\n    $('feedback').textContent=error.message||'No se pudo guardar. Inténtalo de nuevo.';\n  }finally{\n    busy=false;\n    for(const el of form.elements)el.disabled=false;\n  }\n  refresh();\n}\nform.onsubmit=event=>{\n  event.preventDefault();\n  const title=form.elements.title.value.trim();\n  if(!title){$('feedback').textContent='Escribe un título.';return;}\n  mutate({id:editId||crypto.randomUUID(),day:selected,title,kind:form.elements.kind.value,body:form.elements.body.value});\n};\nfunction tab(showCalendar){\n  $('habits').hidden=true;\n  $('habitsTab').setAttribute('aria-pressed','false');\n  $('calendar').hidden=!showCalendar;\n  $('agenda').hidden=showCalendar;\n  $('calendarTab').setAttribute('aria-pressed',String(showCalendar));\n  $('agendaTab').setAttribute('aria-pressed',String(!showCalendar));\n}\n$('calendarTab').onclick=()=>tab(true);\n$('agendaTab').onclick=()=>tab(false);\n$('prev').onclick=()=>{view=civil(view.getUTCFullYear(),view.getUTCMonth()-1,1);renderCalendar();};\n$('next').onclick=()=>{view=civil(view.getUTCFullYear(),view.getUTCMonth()+1,1);renderCalendar();};\n$('todayBtn').onclick=()=>{view=asDate(madridToday());renderCalendar();};\n$('addToday').onclick=()=>{openDay(madridToday(),$('addToday'));if(!busy){resetForm();form.elements.title.focus();}};\n$('close').onclick=closePanel;\n$('cancelEdit').onclick=resetForm;\ndocument.addEventListener('keydown',event=>{if(event.key==='Escape')closePanel();});\nwindow.addEventListener('focus',()=>{refresh();loadHabits();});\nsetInterval(()=>{refresh();loadHabits();},15000);\nrenderCalendar();renderAgenda();refresh();\n\nlet habitData={definitions:[],days:[]}, habitWeek=asDate(madridToday()), habitBusy=false, habitLoading=false;\nfunction weekDates(){\n  const start=new Date(habitWeek);\n  start.setUTCDate(start.getUTCDate()-(start.getUTCDay()+6)%7);\n  return Array.from({length:7},(_,i)=>civil(start.getUTCFullYear(),start.getUTCMonth(),start.getUTCDate()+i));\n}\nfunction renderHabits(){\n  const dates=weekDates(), keys=dates.map(dateKey), today=madridToday();\n  $('habitWeek').textContent=format(dates[0],{day:'numeric',month:'long'})+' – '+format(dates[6],{day:'numeric',month:'long',year:'numeric'});\n  $('habitNext').disabled=keys[6]>=today;\n  const cards=habitData.definitions.map(habit=>{\n    const checked=new Set(habitData.days.filter(item=>item.habit_id===habit.id).map(item=>item.day));\n    const completed=keys.filter(key=>checked.has(key)).length;\n    const card=make('div','','habit-card'), heading=make('div','','habit-heading');\n    heading.append(make('strong',habit.title),make('span',completed+' / 7 días','habit-progress'));\n    const progress=document.createElement('progress');\n    progress.max=7;progress.value=completed;progress.setAttribute('aria-label','Progreso semanal de '+habit.title);\n    const buttons=make('div','','habit-days');\n    dates.forEach((date,i)=>{\n      const key=keys[i], done=checked.has(key), button=make('button','','habit-check');\n      button.append(make('span',format(date,{weekday:'short'})),make('strong',date.getUTCDate()),make('span',done?'✓':'○'));\n      button.setAttribute('aria-label',habit.title+', '+format(date,{dateStyle:'full'}));\n      button.setAttribute('aria-pressed',String(done));\n      button.disabled=habitBusy||key>today;\n      button.onclick=()=>saveHabit({action:'check',id:habit.id,day:key,done:!done});\n      buttons.append(button);\n    });\n    card.append(heading,progress,buttons);\n    return card;\n  });\n  $('habitList').replaceChildren(...cards);\n}\nasync function loadHabits(){\n  if(habitBusy||habitLoading)return;\n  habitLoading=true;\n  try{\n    const response=await fetch('/api/habits');\n    if(!response.ok)throw new Error(response.status===401?'Desbloquea la agenda para ver tus hábitos.':'No se pudieron cargar los hábitos. Se volverá a intentar.');\n    const data=await response.json();\n    if(!habitBusy){habitData=data;renderHabits();$('habitFeedback').textContent='Guardado y sincronizado entre tus dispositivos.';}\n  }catch(error){$('habitFeedback').textContent=error.message;}\n  finally{habitLoading=false;}\n}\nasync function saveHabit(payload){\n  if(habitBusy)return;\n  habitBusy=true;\n  $('habitCreate').disabled=true;\n  $('habitFeedback').textContent='Guardando…';\n  renderHabits();\n  try{\n    const response=await fetch('/api/habits',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(payload)});\n    if(!response.ok)throw new Error(await response.text());\n    if(payload.action==='create'){\n      habitData.definitions.push({id:payload.id,title:payload.title});\n      $('habitForm').reset();\n    }else{\n      habitData.days=habitData.days.filter(item=>item.habit_id!==payload.id||item.day!==payload.day);\n      if(payload.done)habitData.days.push({habit_id:payload.id,day:payload.day});\n    }\n    $('habitFeedback').textContent='Guardado y sincronizado entre tus dispositivos.';\n  }catch(error){$('habitFeedback').textContent=error.message||'No se pudo guardar. Inténtalo de nuevo.';}\n  finally{habitBusy=false;$('habitCreate').disabled=false;renderHabits();}\n}\n$('habitsTab').onclick=()=>{\n  $('calendar').hidden=true;$('agenda').hidden=true;$('habits').hidden=false;\n  $('calendarTab').setAttribute('aria-pressed','false');$('agendaTab').setAttribute('aria-pressed','false');\n  $('habitsTab').setAttribute('aria-pressed','true');closePanel();loadHabits();\n};\n$('habitPrev').onclick=()=>{habitWeek.setUTCDate(habitWeek.getUTCDate()-7);renderHabits();};\n$('habitNext').onclick=()=>{habitWeek.setUTCDate(habitWeek.getUTCDate()+7);renderHabits();};\n$('habitToday').onclick=()=>{habitWeek=asDate(madridToday());renderHabits();};\n$('habitForm').onsubmit=event=>{\n  event.preventDefault();\n  const title=$('habitName').value.trim();\n  if(title)saveHabit({action:'create',id:crypto.randomUUID(),title});\n};\nloadHabits();\n</script>\n</body>\n</html>\n";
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

  const expires = String(Math.floor(Date.now()/1000)+sessionSeconds);
  const signature = hex(await crypto.subtle.sign('HMAC',await sessionKey(lock,'sign'),encoder.encode(expires)));
  return new Response(null,{status:303,headers:{
    Location:'/', 'Cache-Control':'private, no-store',
    'Set-Cookie':cookieName+'='+expires+'.'+signature+'; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age='+sessionSeconds
  }});
}

const defaultHabits = [
  {id:'water',title:'Beber agua'},
  {id:'exercise',title:'Hacer ejercicio'},
  {id:'food',title:'Comer bien'}
];

async function habits(request, env) {
  const owner = request.headers.get('oai-authenticated-user-id');
  if (!owner) return new Response('Inicia sesión.',{status:401});
  const {results:custom} = await env.DB.prepare('SELECT id,title FROM habits WHERE owner=? ORDER BY title,id').bind(owner).all();
  const definitions = [...defaultHabits,...custom];
  if (request.method === 'GET') {
    const {results:days} = await env.DB.prepare('SELECT habit_id,day FROM habit_days WHERE owner=? ORDER BY day,habit_id').bind(owner).all();
    return Response.json({definitions,days});
  }
  if (request.method !== 'POST' || request.headers.get('Origin') !== new URL(request.url).origin)
    return new Response('Solicitud no permitida.',{status:403});
  const data = await request.json();
  if (data.action === 'create') {
    if (typeof data.id !== 'string' || !/^[a-f0-9-]{36}$/.test(data.id) ||
        typeof data.title !== 'string' || !data.title.trim() || data.title.length>80)
      return new Response('Revisa el nombre del hábito.',{status:400});
    await env.DB.prepare('INSERT INTO habits (owner,id,title) VALUES (?,?,?) ON CONFLICT(owner,id) DO NOTHING')
      .bind(owner,data.id,data.title.trim()).run();
  } else if (data.action === 'check') {
    const today = new Intl.DateTimeFormat('sv-SE',{timeZone:'Europe/Madrid'}).format(new Date());
    if (!definitions.some(habit=>habit.id===data.id) || typeof data.done !== 'boolean' ||
        typeof data.day !== 'string' || !/^\d{4}-\d{2}-\d{2}$/.test(data.day) ||
        !Number.isFinite(Date.parse(data.day)) || new Date(data.day).toISOString().slice(0,10)!==data.day ||
        data.day>today)
      return new Response('Selecciona un hábito y una fecha válidos hasta hoy.',{status:400});
    if (data.done) {
      await env.DB.prepare('INSERT INTO habit_days (owner,habit_id,day) VALUES (?,?,?) ON CONFLICT(owner,habit_id,day) DO NOTHING')
        .bind(owner,data.id,data.day).run();
    } else {
      await env.DB.prepare('DELETE FROM habit_days WHERE owner=? AND habit_id=? AND day=?')
        .bind(owner,data.id,data.day).run();
    }
  } else return new Response('Acción no válida.',{status:400});
  return Response.json({ok:true});
}

async function entries(request, env) {
  const owner = request.headers.get('oai-authenticated-user-id');
  if (!owner) return new Response('Inicia sesión con ChatGPT.', {status:401});
  if (request.method === 'GET') {
    const {results} = await env.DB.prepare('SELECT id,day,title,kind,body FROM entries WHERE owner=? ORDER BY day,id').bind(owner).all();
    return Response.json(results);
  }
  if (request.method !== 'POST' || request.headers.get('Origin') !== new URL(request.url).origin)
    return new Response('Solicitud no permitida.', {status:403});
  const {id,day,title,kind,body,remove} = await request.json();
  if (typeof id !== 'string' || !/^[a-f0-9-]{36}$/.test(id)) return new Response('Identificador no válido.', {status:400});
  if (remove === true) {
    await env.DB.prepare('DELETE FROM entries WHERE owner=? AND id=?').bind(owner,id).run();
  } else {
    if (typeof day !== 'string' || !/^\d{4}-\d{2}-\d{2}$/.test(day) ||
        typeof title !== 'string' || !title.trim() || title.length > 100 ||
        typeof body !== 'string' || body.length > 4000 || !['Nota','Recordatorio'].includes(kind))
      return new Response('Revisa los campos.', {status:400});
    await env.DB.prepare(`INSERT INTO entries (owner,id,day,title,kind,body) VALUES (?,?,?,?,?,?)
      ON CONFLICT(owner,id) DO UPDATE SET day=excluded.day,title=excluded.title,kind=excluded.kind,body=excluded.body`)
      .bind(owner,id,day,title.trim(),kind,body).run();
  }
  return Response.json({ok:true});
}
export default {
  async fetch(request,env) {
    const path = new URL(request.url).pathname;
    if (!['/','/unlock','/api/entries','/api/habits'].includes(path)) return new Response('Página no encontrada.',{status:404});
    try {
      const blocked = await passwordGate(request,env,path);
      if (blocked) return blocked;
      const response = path === '/'
        ? new Response(page,{headers:{'Content-Type':'text/html; charset=utf-8'}})
        : path === '/api/habits' ? await habits(request,env) : await entries(request,env);
      response.headers.set('Cache-Control','private, no-store');
      return response;
    } catch (error) {
      console.error(error);
      return new Response('No se pudo sincronizar. Inténtalo de nuevo.',{status:500});
    }
  }
};

const page = "<!doctype html>\n<html lang=\"es\">\n<head>\n<meta charset=\"utf-8\">\n<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n<title>Agenda Madrid</title>\n<style>\n:root{color-scheme:light;--paper:#fbfaf6;--ink:#252432;--muted:#666273;--line:#eae6e0;--accent:#5c41ad;--pale:#eee8fc}\n*{box-sizing:border-box}body{margin:0;background:var(--paper);color:var(--ink);font:15px system-ui,sans-serif}button,input,select,textarea{font:inherit}button{cursor:pointer;color:inherit}button:focus-visible,a:focus-visible,input:focus-visible,textarea:focus-visible,select:focus-visible{outline:3px solid #9476db;outline-offset:2px}\nheader{background:#fff;border-bottom:1px solid var(--line)}.bar,main{max-width:1240px;margin:auto;padding-inline:clamp(12px,4vw,48px)}.bar{min-height:69px;display:flex;align-items:center;justify-content:space-between;gap:12px}.brand{display:flex;align-items:center;gap:10px;font-weight:750}.logo{display:grid;place-items:center;background:var(--accent);color:white;width:35px;height:35px;border-radius:10px}.status{color:var(--muted);font-size:12px;text-align:right}\nmain{padding-block:38px}.kicker{color:var(--accent);font-weight:750;font-size:11px;letter-spacing:.15em;text-transform:uppercase}h1,h2{font-family:Georgia,serif;font-weight:500;margin:0}h1{font-size:clamp(38px,6vw,62px);letter-spacing:-.045em;margin:7px 0}h2{font-size:clamp(23px,3vw,33px);text-transform:capitalize}.intro{color:var(--muted);margin:0 0 25px}.top,.controls,.tabs,.legend{display:flex;align-items:center;gap:8px;flex-wrap:wrap}.top,.controls{justify-content:space-between}.tabs{padding:4px;background:#eeebe5;border-radius:12px}.tabs button,.plain,.primary{border:0;border-radius:8px;padding:9px 13px;background:transparent}.tabs button[aria-pressed=true],.plain{background:#fff;box-shadow:0 1px 3px #25243218}.primary{background:var(--accent);color:#fff;font-weight:700}.workspace{display:flex;gap:18px;align-items:start;margin-top:18px}.surface,aside{background:white;border:1px solid var(--line);border-radius:17px;overflow:hidden}.surface{flex:1;min-width:0}.controls{padding:18px}.grid{display:grid;grid-template-columns:repeat(7,minmax(0,1fr))}.weekday{text-align:center;background:#f7f5f1;color:var(--muted);padding:11px 0;font-size:12px;font-weight:700}.day{border:0;border-right:1px solid var(--line);border-bottom:1px solid var(--line);min-height:91px;background:white;text-align:left;display:flex;flex-direction:column;align-items:start;padding:7px;gap:5px;min-width:0}.day:nth-child(7n){border-right:0}.day:hover,.day[aria-pressed=true]{background:var(--pale)}.day.other{background:#f8f7f3;color:#706d76}.number{display:grid;place-items:center;width:25px;height:25px;font-weight:650;font-size:13px}.today .number{background:var(--accent);border-radius:50%;color:white}.pill{display:block;max-width:100%;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;border-radius:5px;padding:3px 6px;font-size:11px;font-weight:650;background:var(--pale);color:#4d338f}.nacional{background:#fae9dd;color:#913c16}.regional{background:#e3f3ee;color:#1f6654}.local{background:#fae6ed;color:#8c3656}.legend{padding:13px 16px}.legend a{margin-left:auto;font-size:12px;color:var(--accent)}.coverage{color:var(--muted);padding:0 16px;font-size:12px}\naside{width:310px;flex:none;padding:18px;position:sticky;top:12px}aside .controls{padding:0 0 12px}aside h2{font-size:25px}label{display:block;font-weight:650;margin:10px 0}input,textarea,select{width:100%;border:1px solid #d8d1df;border-radius:8px;background:#fff;padding:9px;margin-top:4px;color:var(--ink)}textarea{min-height:85px;resize:vertical}.entry,.agenda-row{background:#faf8fe;border:1px solid var(--line);border-radius:10px;padding:10px;margin:8px 0;overflow-wrap:anywhere}.entry p{white-space:pre-wrap;margin:6px 0}.agenda{padding:0 18px 15px}.agenda-row{width:100%;display:flex;align-items:center;gap:12px;text-align:left}.date-badge{flex:0 0 56px;text-align:center;font-size:12px;color:var(--accent);font-weight:700}.agenda-row .pill{margin-top:4px;width:max-content}.error{color:#a02343}.hint{font-size:12px;color:var(--muted)}[hidden]{display:none!important}\n@media(max-width:860px){aside{position:fixed;inset:0 0 0 auto;width:min(100%,340px);z-index:2;border-radius:15px 0 0 15px;overflow:auto;box-shadow:0 0 0 100vmax #19122655}}@media(max-width:600px){main{padding-block:22px}.controls{padding:12px}.day{padding:3px;min-height:65px}.day .pill{font-size:9px;padding:2px 3px}.number{width:22px;height:22px}}\n\n.habit-content{padding:0 18px 22px}.habit-card{border:1px solid var(--line);border-radius:12px;padding:16px;margin:12px 0}.habit-heading{display:flex;justify-content:space-between;align-items:center;gap:12px;margin-bottom:12px}.habit-heading strong{font-size:16px}.habit-days{display:grid;grid-template-columns:repeat(7,minmax(0,1fr));gap:6px}.habit-check{display:flex;flex-direction:column;align-items:center;gap:5px;border:1px solid #d8d1df;background:white;border-radius:8px;padding:9px 2px;font-size:14px}.habit-check[aria-pressed=true]{background:var(--pale);border-color:var(--accent);color:var(--accent)}.habit-check:disabled{opacity:.5;cursor:default}.habit-add{display:flex;align-items:center;gap:10px}.habit-add input{margin:0}.habit-add button{flex:none}.habit-progress{font-size:14px;color:var(--muted)}.habit-card progress{width:100%;height:7px;accent-color:var(--accent);margin-bottom:10px}\n</style>\n</head>\n<body>\n<header><div class=\"bar\"><div class=\"brand\"><span class=\"logo\" aria-hidden=\"true\"><svg width=\"20\" height=\"20\" viewBox=\"0 0 24 24\" fill=\"none\" stroke=\"currentColor\" stroke-width=\"1.7\"><rect x=\"3\" y=\"5\" width=\"18\" height=\"16\" rx=\"3\"/><path d=\"M7 3v5m10-5v5M3 11h18m-13 5h3m2 0h3\"/></svg></span> Agenda Madrid</div><div id=\"status\" class=\"status\" role=\"status\">Conectando…</div></div></header>\n<main>\n<div class=\"kicker\">Tu agenda personal · Madrid</div><h1>Mi calendario</h1><p class=\"intro\">Tus notas, recordatorios y festivos en un mismo lugar.</p>\n<div class=\"top\"><nav class=\"tabs\" aria-label=\"Vistas\"><button id=\"agendaTab\" aria-pressed=\"true\">Próximos eventos</button><button id=\"calendarTab\" aria-pressed=\"false\">Calendario</button><button id=\"habitsTab\" aria-pressed=\"false\">Hábitos</button></nav><button id=\"addToday\" class=\"primary\">＋ Nueva nota</button></div>\n<div class=\"workspace\">\n<section class=\"surface\" aria-label=\"Vista de la agenda\">\n<div id=\"calendar\" hidden><div class=\"controls\"><h2 id=\"month\"></h2><div><button id=\"prev\" class=\"plain\" aria-label=\"Mes anterior\">‹</button> <button id=\"todayBtn\" class=\"plain\">Hoy</button> <button id=\"next\" class=\"plain\" aria-label=\"Mes siguiente\">›</button></div></div><div class=\"grid\" id=\"grid\"></div>\n<div class=\"legend\"><span class=\"pill nacional\">España</span><span class=\"pill regional\">Comunidad de Madrid</span><span class=\"pill local\">Madrid capital</span><a href=\"https://www.comunidad.madrid/empleo/calendario-laboral-comunidad-madrid-municipios\" target=\"_blank\" rel=\"noopener\">Fuente oficial ↗</a></div><p class=\"coverage\">Festivos oficiales cargados para 2026 y 2027.</p></div>\n<div id=\"agenda\"><div class=\"controls\"><h2>Próximos eventos</h2></div><div id=\"upcoming\" class=\"agenda\"></div></div>\n<div id=\"habits\" hidden>\n<div class=\"controls\"><div><h2>Mis hábitos</h2><p class=\"hint\">Marca cada día lo que has conseguido.</p></div><div><button id=\"habitPrev\" class=\"plain\" aria-label=\"Semana anterior\">‹</button> <button id=\"habitToday\" class=\"plain\">Esta semana</button> <button id=\"habitNext\" class=\"plain\" aria-label=\"Semana siguiente\">›</button></div></div>\n<div class=\"habit-content\"><p id=\"habitWeek\"></p><p id=\"habitFeedback\" role=\"status\" class=\"hint\">Cargando hábitos…</p><div id=\"habitList\"></div>\n<form id=\"habitForm\"><label for=\"habitName\">Añadir un hábito</label><div class=\"habit-add\"><input id=\"habitName\" required maxlength=\"80\" placeholder=\"Por ejemplo, leer o dormir bien\"><button class=\"primary\" id=\"habitCreate\">Añadir</button></div></form></div></div>\n</section>\n<aside id=\"panel\" hidden aria-labelledby=\"selectedLabel\"><div class=\"controls\"><div><div class=\"kicker\">Detalle del día</div><h2 id=\"selectedLabel\"></h2></div><button id=\"close\" class=\"plain\" aria-label=\"Cerrar panel\">×</button></div><div id=\"daily\"></div>\n<form id=\"form\"><label>Título<input name=\"title\" required maxlength=\"100\" placeholder=\"¿Qué quieres recordar?\"></label><label>Tipo<select name=\"kind\"><option>Nota</option><option>Recordatorio</option></select></label><label>Detalles<textarea name=\"body\" maxlength=\"4000\" placeholder=\"Añade más información…\"></textarea></label>\n<button class=\"primary\" id=\"save\">Guardar</button> <button type=\"button\" class=\"plain\" id=\"cancelEdit\" hidden>Cancelar edición</button><p id=\"feedback\" class=\"hint\" role=\"status\"></p></form></aside>\n</div>\n</main>\n<script>\nconst holidayYears = {\n  2026: [['01-01','Año Nuevo'],['01-06','Reyes'],['04-02','Jueves Santo','regional'],['04-03','Viernes Santo'],['05-01','Fiesta del Trabajo'],['05-02','Día de la Comunidad de Madrid','regional'],['05-15','San Isidro','local'],['08-15','Asunción de la Virgen'],['10-12','Fiesta Nacional de España'],['11-02','Todos los Santos (traslado)'],['11-09','La Almudena','local'],['12-07','Día de la Constitución (traslado)'],['12-08','Inmaculada Concepción'],['12-25','Navidad']],\n  2027: [['01-01','Año Nuevo'],['01-06','Reyes'],['03-19','San José','regional'],['03-25','Jueves Santo','regional'],['03-26','Viernes Santo'],['05-01','Fiesta del Trabajo'],['05-15','San Isidro','local'],['08-16','Asunción de la Virgen (traslado)'],['10-12','Fiesta Nacional de España'],['11-01','Todos los Santos'],['11-09','La Almudena','local'],['12-06','Día de la Constitución'],['12-08','Inmaculada Concepción'],['12-25','Navidad']]\n};\nconst kinds = {nacional:'España',regional:'Comunidad de Madrid',local:'Madrid capital'};\nconst holidays = Object.entries(holidayYears).flatMap(([year,items]) =>\n  items.map(([date,title,scope='nacional']) => ({day:year+'-'+date,title,scope,kind:kinds[scope]})));\nconst $ = id => document.getElementById(id);\nconst make = (tag,label='',className='') => {\n  const el=document.createElement(tag);\n  el.textContent=label;\n  el.className=className;\n  return el;\n};\nconst dateKey = date => [date.getUTCFullYear(),date.getUTCMonth()+1,date.getUTCDate()].map(n=>String(n).padStart(2,'0')).join('-');\nconst asDate = day => new Date(day+'T00:00:00Z');\nconst madridToday = () => new Intl.DateTimeFormat('sv-SE',{timeZone:'Europe/Madrid'}).format(new Date());\nconst format = (date,opts) => date.toLocaleDateString('es-ES',{...opts,timeZone:'UTC'});\nconst civil = (year,month,day) => new Date(Date.UTC(year,month,day));\nlet view=asDate(madridToday()), selected=null, notes=[], editId=null, busy=false, syncing=false;\nlet returnFocus;\nconst form=$('form');\nconst events=()=>[...holidays,...notes];\nfunction renderCalendar(){\n  const year=view.getUTCFullYear(), month=view.getUTCMonth();\n  $('month').textContent=format(view,{month:'long',year:'numeric'});\n  const first=civil(year,month,1), offset=(first.getUTCDay()+6)%7;\n  const days=civil(year,month+1,0).getUTCDate();\n  const items=events();\n  const cells=['Lun','Mar','Mié','Jue','Vie','Sáb','Dom'].map(day=>make('div',day,'weekday'));\n  for(let i=0;i<Math.ceil((offset+days)/7)*7;i++){\n    const date=civil(year,month,1-offset+i), key=dateKey(date);\n    const button=make('button','','day'+(date.getUTCMonth()!==month?' other':'')+(key===madridToday()?' today':''));\n    button.dataset.day=key;\n    button.setAttribute('aria-pressed',String(key===selected));\n    button.setAttribute('aria-label',format(date,{dateStyle:'full'}));\n    button.append(make('span',date.getUTCDate(),'number'));\n    const entries=items.filter(item=>item.day===key);\n    entries.slice(0,2).forEach(item=>button.append(make('span',item.title,'pill '+(item.scope||''))));\n    if(entries.length>2) button.append(make('span','+'+(entries.length-2),'hint'));\n    button.onclick=()=>openDay(key,button);\n    cells.push(button);\n  }\n  $('grid').replaceChildren(...cells);\n}\nfunction renderAgenda(){\n  const upcoming=events().filter(item=>item.day>=madridToday()).sort((a,b)=>a.day.localeCompare(b.day));\n  $('upcoming').replaceChildren(...upcoming.map(item=>{\n    const row=make('button','','agenda-row');\n    const desc=make('div');\n    desc.append(make('strong',item.title),make('span',item.kind,'pill '+(item.scope||'')));\n    row.append(make('span',format(asDate(item.day),{day:'numeric',month:'short',year:'numeric'}),'date-badge'),desc);\n    row.onclick=()=>openDay(item.day,row);\n    return row;\n  }));\n  if(!upcoming.length) $('upcoming').append(make('p','No hay eventos próximos.','hint'));\n}\nfunction renderDaily(){\n  $('daily').replaceChildren();\n  if(!selected)return;\n  for(const item of events().filter(item=>item.day===selected)){\n    const card=make('div','','entry');\n    card.append(make('span',item.kind,'pill '+(item.scope||'')),make('p',item.title));\n    if(item.body)card.append(make('p',item.body,'hint'));\n    if(item.id){\n      const edit=make('button','Editar','plain'), remove=make('button','Eliminar','plain');\n      edit.onclick=()=>{\n        if(busy)return;\n        editId=item.id;\n        for(const key of ['title','kind','body'])form.elements[key].value=item[key];\n        $('cancelEdit').hidden=false;\n        form.elements.title.focus();\n      };\n      remove.onclick=()=>{if(!busy && confirm('¿Eliminar «'+item.title+'»?')) mutate({id:item.id,remove:true});};\n      card.append(edit,' ',remove);\n    }\n    $('daily').append(card);\n  }\n}\nfunction resetForm(){\n  editId=null;\n  form.reset();\n  $('cancelEdit').hidden=true;\n  $('feedback').textContent='';\n}\nfunction openDay(day,trigger){\n  if(busy)return;\n  if(selected!==day)resetForm();\n  returnFocus=trigger;\n  selected=day;\n  $('selectedLabel').textContent=format(asDate(day),{weekday:'long',day:'numeric',month:'long',year:'numeric'});\n  $('panel').hidden=false;\n  renderDaily();\n  document.querySelectorAll('.day').forEach(button=>button.setAttribute('aria-pressed',String(button.dataset.day===day)));\n  $('close').focus();\n}\nfunction closePanel(){\n  if(busy || !selected)return;\n  const old=selected;\n  selected=null;\n  resetForm();\n  $('panel').hidden=true;\n  const button=document.querySelector('.day[data-day=\"'+old+'\"]');\n  if(button)button.setAttribute('aria-pressed','false');\n  (returnFocus?.isConnected?returnFocus:(!$('calendar').hidden&&button)||$('addToday')).focus();\n}\nasync function refresh(){\n  if(syncing||busy)return;\n  syncing=true;\n  try{\n    const response=await fetch('/api/entries');\n    if(response.status===401){\n      const link=make('a','Desbloquea la agenda para sincronizar');\n      link.href='/';\n      $('status').replaceChildren(link);\n      return;\n    }\n    if(!response.ok)throw new Error();\n    const next=await response.json();\n    $('status').textContent='● Sincronizado · Madrid';\n    if(!busy && JSON.stringify(next)!==JSON.stringify(notes)){\n      notes=next;\n      renderCalendar();renderAgenda();renderDaily();\n    }\n  }catch{\n    $('status').textContent='Sin conexión con la agenda';\n  }finally{syncing=false;}\n}\nasync function mutate(payload){\n  if(busy)return;\n  busy=true;\n  for(const el of form.elements)el.disabled=true;\n  $('feedback').textContent='Guardando…';\n  try{\n    const response=await fetch('/api/entries',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(payload)});\n    if(!response.ok)throw new Error(await response.text());\n    notes=notes.filter(item=>item.id!==payload.id);\n    if(!payload.remove)notes.push(payload);\n    if(!payload.remove || editId===payload.id)resetForm();\n    $('feedback').textContent=payload.remove?'Eliminado':'Guardado en tu agenda';\n    renderCalendar();renderAgenda();renderDaily();\n  }catch(error){\n    $('feedback').textContent=error.message||'No se pudo guardar. Inténtalo de nuevo.';\n  }finally{\n    busy=false;\n    for(const el of form.elements)el.disabled=false;\n  }\n  refresh();\n}\nform.onsubmit=event=>{\n  event.preventDefault();\n  const title=form.elements.title.value.trim();\n  if(!title){$('feedback').textContent='Escribe un título.';return;}\n  mutate({id:editId||crypto.randomUUID(),day:selected,title,kind:form.elements.kind.value,body:form.elements.body.value});\n};\nfunction tab(showCalendar){\n  $('habits').hidden=true;\n  $('habitsTab').setAttribute('aria-pressed','false');\n  $('calendar').hidden=!showCalendar;\n  $('agenda').hidden=showCalendar;\n  $('calendarTab').setAttribute('aria-pressed',String(showCalendar));\n  $('agendaTab').setAttribute('aria-pressed',String(!showCalendar));\n}\n$('calendarTab').onclick=()=>tab(true);\n$('agendaTab').onclick=()=>tab(false);\n$('prev').onclick=()=>{view=civil(view.getUTCFullYear(),view.getUTCMonth()-1,1);renderCalendar();};\n$('next').onclick=()=>{view=civil(view.getUTCFullYear(),view.getUTCMonth()+1,1);renderCalendar();};\n$('todayBtn').onclick=()=>{view=asDate(madridToday());renderCalendar();};\n$('addToday').onclick=()=>{openDay(madridToday(),$('addToday'));if(!busy){resetForm();form.elements.title.focus();}};\n$('close').onclick=closePanel;\n$('cancelEdit').onclick=resetForm;\ndocument.addEventListener('keydown',event=>{if(event.key==='Escape')closePanel();});\nwindow.addEventListener('focus',()=>{refresh();loadHabits();});\nsetInterval(()=>{refresh();loadHabits();},15000);\nrenderCalendar();renderAgenda();refresh();\n\nlet habitData={definitions:[],days:[]}, habitWeek=asDate(madridToday()), habitBusy=false, habitLoading=false;\nfunction weekDates(){\n  const start=new Date(habitWeek);\n  start.setUTCDate(start.getUTCDate()-(start.getUTCDay()+6)%7);\n  return Array.from({length:7},(_,i)=>civil(start.getUTCFullYear(),start.getUTCMonth(),start.getUTCDate()+i));\n}\nfunction renderHabits(){\n  const dates=weekDates(), keys=dates.map(dateKey), today=madridToday();\n  $('habitWeek').textContent=format(dates[0],{day:'numeric',month:'long'})+' – '+format(dates[6],{day:'numeric',month:'long',year:'numeric'});\n  $('habitNext').disabled=keys[6]>=today;\n  const cards=habitData.definitions.map(habit=>{\n    const checked=new Set(habitData.days.filter(item=>item.habit_id===habit.id).map(item=>item.day));\n    const completed=keys.filter(key=>checked.has(key)).length;\n    const card=make('div','','habit-card'), heading=make('div','','habit-heading');\n    heading.append(make('strong',habit.title),make('span',completed+' / 7 días','habit-progress'));\n    const progress=document.createElement('progress');\n    progress.max=7;progress.value=completed;progress.setAttribute('aria-label','Progreso semanal de '+habit.title);\n    const buttons=make('div','','habit-days');\n    dates.forEach((date,i)=>{\n      const key=keys[i], done=checked.has(key), button=make('button','','habit-check');\n      button.append(make('span',format(date,{weekday:'short'})),make('strong',date.getUTCDate()),make('span',done?'✓':'○'));\n      button.setAttribute('aria-label',habit.title+', '+format(date,{dateStyle:'full'}));\n      button.setAttribute('aria-pressed',String(done));\n      button.disabled=habitBusy||key>today;\n      button.onclick=()=>saveHabit({action:'check',id:habit.id,day:key,done:!done});\n      buttons.append(button);\n    });\n    card.append(heading,progress,buttons);\n    return card;\n  });\n  $('habitList').replaceChildren(...cards);\n}\nasync function loadHabits(){\n  if(habitBusy||habitLoading)return;\n  habitLoading=true;\n  try{\n    const response=await fetch('/api/habits');\n    if(!response.ok)throw new Error(response.status===401?'Desbloquea la agenda para ver tus hábitos.':'No se pudieron cargar los hábitos. Se volverá a intentar.');\n    const data=await response.json();\n    if(!habitBusy){habitData=data;renderHabits();$('habitFeedback').textContent='Guardado y sincronizado entre tus dispositivos.';}\n  }catch(error){$('habitFeedback').textContent=error.message;}\n  finally{habitLoading=false;}\n}\nasync function saveHabit(payload){\n  if(habitBusy)return;\n  habitBusy=true;\n  $('habitCreate').disabled=true;\n  $('habitFeedback').textContent='Guardando…';\n  renderHabits();\n  try{\n    const response=await fetch('/api/habits',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(payload)});\n    if(!response.ok)throw new Error(await response.text());\n    if(payload.action==='create'){\n      habitData.definitions.push({id:payload.id,title:payload.title});\n      $('habitForm').reset();\n    }else{\n      habitData.days=habitData.days.filter(item=>item.habit_id!==payload.id||item.day!==payload.day);\n      if(payload.done)habitData.days.push({habit_id:payload.id,day:payload.day});\n    }\n    $('habitFeedback').textContent='Guardado y sincronizado entre tus dispositivos.';\n  }catch(error){$('habitFeedback').textContent=error.message||'No se pudo guardar. Inténtalo de nuevo.';}\n  finally{habitBusy=false;$('habitCreate').disabled=false;renderHabits();}\n}\n$('habitsTab').onclick=()=>{\n  $('calendar').hidden=true;$('agenda').hidden=true;$('habits').hidden=false;\n  $('calendarTab').setAttribute('aria-pressed','false');$('agendaTab').setAttribute('aria-pressed','false');\n  $('habitsTab').setAttribute('aria-pressed','true');closePanel();loadHabits();\n};\n$('habitPrev').onclick=()=>{habitWeek.setUTCDate(habitWeek.getUTCDate()-7);renderHabits();};\n$('habitNext').onclick=()=>{habitWeek.setUTCDate(habitWeek.getUTCDate()+7);renderHabits();};\n$('habitToday').onclick=()=>{habitWeek=asDate(madridToday());renderHabits();};\n$('habitForm').onsubmit=event=>{\n  event.preventDefault();\n  const title=$('habitName').value.trim();\n  if(title)saveHabit({action:'create',id:crypto.randomUUID(),title});\n};\nloadHabits();\n</script>\n</body>\n</html>\n";
