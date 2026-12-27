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
