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
    if (!['/','/unlock','/api/entries','/api/habits','/logout'].includes(path)) return new Response('Página no encontrada.',{status:404});
    try {
      const standalone = env.AUTH_MODE === 'standalone';
      if (standalone) {
        const headers = new Headers(request.headers);
        headers.set('oai-authenticated-user-id','personal');
        request = new Request(request,{headers});
      }
      const blocked = await (standalone ? standaloneGate(request,env,path) : passwordGate(request,env,path));
      if (blocked) return blocked;
      const response = path === '/'
        ? new Response(standalone ? page.replace('<!-- session-controls -->','<form method="post" action="/logout"><button class="plain">Bloquear agenda</button></form>') : page,{headers:{'Content-Type':'text/html; charset=utf-8'}})
        : path === '/api/habits' ? await habits(request,env) : await entries(request,env);
      response.headers.set('Cache-Control','private, no-store');
      return response;
    } catch (error) {
      console.error(error);
      return new Response('No se pudo sincronizar. Inténtalo de nuevo.',{status:500});
    }
  }
};
