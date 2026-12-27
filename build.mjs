import {mkdirSync,readFileSync,writeFileSync} from 'node:fs';
mkdirSync('dist/server',{recursive:true});
writeFileSync('dist/server/index.js',readFileSync('lock.mjs','utf8')+'\n'+readFileSync('standalone.mjs','utf8')+'\n'+readFileSync('habits.mjs','utf8')+'\n'+readFileSync('worker.mjs','utf8')+
  '\nconst page = '+JSON.stringify(readFileSync('index.html','utf8'))+';\n');
