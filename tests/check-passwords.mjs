// Password matching and bounded in-memory input with real PHP cryptography.
import fs from 'node:fs';
import assert from 'node:assert/strict';
import { PHP } from '@php-wasm/universal';
import { loadNodeRuntime } from '@php-wasm/node';

const php=new PHP(await loadNodeRuntime('8.5',{emscriptenOptions:{processId:621}}));
for(const p of ['/kit/lib','/etc','/usr/local/www'])php.mkdirTree(p);
for(const name of ['accounts.php','defaults.php','core.php','presentation.php'])php.writeFile('/kit/lib/'+name,fs.readFileSync(new URL('../lib/'+name,import.meta.url),'utf8'));
const password='  fixture \' " $() \\ ` ☃  ';
const encoded=Buffer.from(password).toString('base64');
let count=0;
function ok(value,label){assert.ok(value,label);count++;}
async function run(body,{input=password+'\n',descriptor='3'}={}){
 php.writeFile('/input',input);
 const settings=Buffer.from(JSON.stringify({descriptor})).toString('base64');
 const response=await php.run({code:`<?php
namespace PFStart {
function getenv($key){return $GLOBALS['descriptor'];}
function putenv($entry){$GLOBALS['descriptor']='';return true;}
function fopen($path,$mode){return \\fopen($path==='php://fd/3'?'/input':$path,$mode);}
}
namespace {
ini_set('display_errors','stderr');error_reporting(E_ALL);
$GLOBALS['descriptor']=json_decode(base64_decode('${settings}'),true)['descriptor'];
require('/kit/lib/accounts.php');require('/kit/lib/defaults.php');require('/kit/lib/core.php');
$candidate=base64_decode('${encoded}');
${body}
}`});
 if(response.errors)throw new Error(response.errors);
 return JSON.parse(response.text);
}

let r=await run(`PFStart\\load_competition_default();echo json_encode([PFStart\\competition_default_is_set(),$GLOBALS['PFSTART_COMPETITION_DEFAULT']===$candidate,$GLOBALS['descriptor']==='']);`);
ok(r.every(Boolean),'hidden input preserves spaces, quotes, backslashes and Unicode and clears the descriptor marker');
for(const [name,hash]of [
 ['bcrypt',`password_hash($candidate,PASSWORD_BCRYPT,['cost'=>4])`],
 ['SHA-512 crypt',`crypt($candidate,'$6$rounds=1000$fixtureSalt$')`],
 ['legacy MD5',`md5($candidate)`]
]){
 r=await run(`$hash=${hash};$before=PFStart\\weak_password($hash,'unrelated');PFStart\\load_competition_default();echo json_encode([!$before,PFStart\\weak_password($hash,'unrelated'),!PFStart\\weak_password(password_hash('another strong value',PASSWORD_BCRYPT,['cost'=>4]),'unrelated')]);`);
 ok(r.every(Boolean),name+' matches only the supplied password without treating unrelated hashes as defaults');
}
r=await run(`PFStart\\load_competition_default();echo json_encode([PFStart\\weak_password(password_hash('pfsense',PASSWORD_BCRYPT,['cost'=>4]),'admin'),PFStart\\weak_password(password_hash('localname',PASSWORD_BCRYPT,['cost'=>4]),'localname'),PFStart\\weak_password('','admin')]);`);
ok(r.every(Boolean),'built-in pfsense, username and empty-password checks remain enabled');
r=await run(`PFStart\\load_competition_default();$hash=password_hash($candidate,PASSWORD_BCRYPT,['cost'=>4]);PFStart\\clear_competition_default();echo json_encode([!PFStart\\competition_default_is_set(),!PFStart\\weak_password($hash,'unrelated')]);`);
ok(r.every(Boolean),'clearing removes the runtime candidate');
r=await run(`PFStart\\load_competition_default();echo json_encode(!PFStart\\competition_default_is_set());`,{descriptor:''});
ok(r,'no marker ignores even an existing transport fixture');
r=await run(`unlink('/input');$failed=false;try{PFStart\\load_competition_default();}catch(Throwable $e){$failed=true;}echo json_encode([$failed,!PFStart\\competition_default_is_set()]);`);
ok(r.every(Boolean),'unavailable input descriptor stops without silently ignoring the supplied default');
for(const input of ['0',' ', 'x'.repeat(4096)]){
 r=await run(`PFStart\\load_competition_default();echo json_encode(PFStart\\competition_default_is_set());`,{input:input+'\n'});
 ok(r,'valid single-line input accepted at length '+input.length);
}
for(const [name,input,descriptor]of [
 ['empty','\n','3'],['absent','','3'],['unterminated',password,'3'],
 ['embedded newline','a\nb\n','3'],['carriage return','a\r\n','3'],['NUL','a\0b\n','3'],
 ['oversized','x'.repeat(4097)+'\n','3'],['wrong descriptor',password+'\n','4']
]){
 r=await run(`$failed=false;try{PFStart\\load_competition_default();}catch(Throwable $e){$failed=true;}echo json_encode([$failed,!PFStart\\competition_default_is_set()]);`,{input,descriptor});
 ok(r.every(Boolean),name+' transport fails closed');
}
r=await run(`PFStart\\load_competition_default();$hash=password_hash($candidate,PASSWORD_BCRYPT,['cost'=>4]);PFStart\\clear_competition_default();$stream=fopen('php://temp','w+');fwrite($stream,'replacement fixture' . "\n");rewind($stream);PFStart\\read_competition_default($stream);fclose($stream);echo json_encode([!PFStart\\weak_password($hash,'admin'),PFStart\\weak_password(password_hash('replacement fixture',PASSWORD_BCRYPT,['cost'=>4]),'admin')]);`);
ok(r.every(Boolean),'replacement changes the candidate used by later matching');
r=await run(`PFStart\\load_competition_default();$hash=password_hash($candidate,PASSWORD_BCRYPT,['cost'=>4]);$before=['hash'=>hash('sha256',password_hash($candidate,PASSWORD_BCRYPT,['cost'=>4])),'state'=>['0',false,null]];$GLOBALS['config']=['system'=>['user'=>[['name'=>'admin','uid'=>'0','bcrypt-hash'=>$hash]]]];function config_get_path($p,$d=null){return $p==='system/user'?$GLOBALS['config']['system']['user']:$d;}file_put_contents('/etc/master.passwd',"root:$hash:0:0::0:0:root:/root:/bin/sh\nadmin:$hash:0:0::0:0:admin:/root:/bin/sh\n");$failed=false;try{PFStart\\verify_rotation(['name'=>'admin','kind'=>'managed'],$before);}catch(Throwable $e){$failed=strpos($e->getMessage(),'still empty or matches a known default')!==false;}echo json_encode($failed);`);
ok(r,'rotation verification rejects reusing the competition default even with a newly salted hash');
console.log(`${count} competition-password checks passed with PHP 8.5.`);
process.exit(0);
