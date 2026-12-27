# Calendario Madrid

Agenda personal con notas, recordatorios, festivos de 2026–2027 y seguimiento semanal de hábitos.

## Desplegar gratis en Cloudflare

[Desplegar en Cloudflare](https://deploy.workers.cloudflare.com/?url=https://github.com/carlinhosbrown/calendario-madrid)

1. Inicia sesión en Cloudflare y abre el enlace anterior.
2. Conecta GitHub, acepta crear la copia del repositorio y la base de datos D1. Si pregunta por los secretos, configura ADMIN_PASSWORD (tu contraseña, 16–128 caracteres) y SESSION_SECRET (una cadena aleatoria distinta, de al menos 32 caracteres).
3. Usa el nombre de Worker `calendario-madrid`. Si se solicitan comandos, usa `npm run build` para construir y `npm run deploy` para desplegar. La base de datos se inicializa mediante las migraciones incluidas.
4. Si no se solicitaron los secretos durante la instalación, en la configuración del Worker abre **Settings → Variables and Secrets** y añade dos valores de tipo **Secret**.
   - `ADMIN_PASSWORD`. Tu contraseña de acceso, entre 16 y 128 caracteres.
   - `SESSION_SECRET`. Una cadena aleatoria distinta de la contraseña, de al menos 32 caracteres. Puedes generarla con `openssl rand -hex 32`.
5. Guarda los secretos y aplica los cambios. Abre la dirección `workers.dev` que muestre Cloudflare y entra con tu contraseña.

El servicio devuelve un mensaje de configuración y bloquea el acceso hasta que ambos secretos estén configurados. Los secretos se introducen únicamente en Cloudflare y no se guardan en GitHub.

Las sesiones duran 12 horas. El botón **Bloquear agenda** cierra la sesión en ese navegador. Cambiar SESSION_SECRET invalida todas las sesiones abiertas. Al cambiar ADMIN_PASSWORD, cambia también SESSION_SECRET.

La agenda permite diez intentos de entrada en cada bloque de 15 minutos. El límite es compartido entre dispositivos.

Si Cloudflare pide el identificador de una base de datos existente, crea una D1 llamada `calendario-madrid` desde **Storage & Databases → D1** y añade su ID como `database_id` en la entrada `d1_databases` de `wrangler.jsonc`.

## Despliegue desde el ordenador

Con Node.js y npm instalados:

```sh
npm install
npx wrangler login
npx wrangler d1 create calendario-madrid
```

Añade el `database_id` devuelto a `wrangler.jsonc`. Después:

```sh
npm run deploy
npx wrangler secret put ADMIN_PASSWORD
npx wrangler secret put SESSION_SECRET
```

Wrangler solicita cada secreto de forma interactiva.

## Datos

Las notas y hábitos se guardan en la base de datos de tu cuenta Cloudflare y se comparten entre tus dispositivos al acceder con la misma contraseña. Esta instalación empieza con una base de datos nueva. Los datos del sitio anterior de ChatGPT requieren una migración aparte.

## Publicación original de Sites

El modo original con identidad de ChatGPT se conserva cuando AUTH_MODE no es `standalone`. La configuración de Cloudflare activa explícitamente el modo de contraseña.
