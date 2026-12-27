// Cloudflare mode uses its own password and never trusts incoming identity headers.
async function standaloneGate(request, env, path) {
  if (typeof env.ADMIN_PASSWORD !== 'string' || env.ADMIN_PASSWORD.length<16 ||
      env.ADMIN_PASSWORD.length>128 || typeof env.SESSION_SECRET !== 'string' || env.SESSION_SECRET.length<32) {
    return new Response('Configura ADMIN_PASSWORD (16–128 caracteres) y SESSION_SECRET (32 caracteres o más) como secretos en Cloudflare.',{status:503,headers:{'Cache-Control':'no-store'}});
  }
  const lock = {session_key:hex(await crypto.subtle.digest('SHA-256',encoder.encode(env.SESSION_SECRET)))};
  if (path === '/logout') {
    if(request.method!=='POST' || request.headers.get('Origin')!==new URL(request.url).origin)
      return new Response('Solicitud no permitida.',{status:403});
    return new Response(null,{status:303,headers:{Location:'/','Set-Cookie':cookieName+'=; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=0','Cache-Control':'no-store'}});
  }
  if (path !== '/unlock') {
    if (await unlocked(request,lock)) return null;
    return path === '/' ? lockPage(false) : new Response('Desbloquea la agenda para continuar.',{status:401,headers:{'Cache-Control':'no-store'}});
  }
  if(request.method!=='POST' || request.headers.get('Origin')!==new URL(request.url).origin)
    return new Response('Solicitud no permitida.',{status:403});
  if(!request.headers.get('Content-Type')?.startsWith('application/x-www-form-urlencoded'))
    return new Response('Formato no permitido.',{status:415});
  const window = Math.floor(Date.now()/900000);
  // One shared limit protects this single-owner agenda across all visitors.
  const attempt = await env.DB.prepare(`INSERT INTO standalone_attempts (id,attempt_window,attempts) VALUES (1,?,1)
    ON CONFLICT(id) DO UPDATE SET
    attempts=CASE WHEN attempt_window=excluded.attempt_window THEN attempts+1 ELSE 1 END,
    attempt_window=excluded.attempt_window
    WHERE attempt_window<>excluded.attempt_window OR attempts<10 RETURNING attempts`).bind(window).first();
  if(!attempt)return lockPage(false,'Demasiados intentos. Vuelve a probar en unos minutos.',429);
  const form=await request.formData();
  const password=form.get('password');
  if(typeof password!=='string' || password.length<16 || password.length>128)
    return lockPage(false,'La contraseña es incorrecta.',401);
  const key=await sessionKey(lock,'sign');
  const expected=await crypto.subtle.sign('HMAC',key,encoder.encode(env.ADMIN_PASSWORD));
  if(!await crypto.subtle.verify('HMAC',await sessionKey(lock,'verify'),expected,encoder.encode(password)))
    return lockPage(false,'La contraseña es incorrecta.',401);
  return issueSession(lock);
}
