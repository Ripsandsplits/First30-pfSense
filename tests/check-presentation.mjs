import fs from 'node:fs';
import { PHP } from '@php-wasm/universal';
import { loadNodeRuntime } from '@php-wasm/node';
const php = new PHP(await loadNodeRuntime('8.5',{emscriptenOptions:{processId:622}}));
for(const directory of ['/work/lib','/work/tests'])php.mkdirTree(directory);
for(const file of ['lib/presentation.php','tests/presentation-test.php'])php.writeFile('/work/'+file,fs.readFileSync(new URL('../'+file,import.meta.url)));
let response;
try { response=await php.run({scriptPath:'/work/tests/presentation-test.php'}); }
catch(error) { if(!error.response)throw error; response=error.response; }
console.log(response.text);
if(response.errors)console.error(response.errors);
process.exit(response.exitCode);
