// Real PHP/OpenSSL in memory. Native firewall APIs and terminal input are simulated.
import fs from 'node:fs';
import assert from 'node:assert/strict';
import {pbkdf2Sync, createDecipheriv} from 'node:crypto';
import {PHP} from '@php-wasm/universal';
import {loadNodeRuntime} from '@php-wasm/node';
const php = new PHP(await loadNodeRuntime(process.env.PHP_TEST_VERSION || '8.5', {emscriptenOptions:{processId:783}}));
for(const path of ['/conf','/vault','/var/run','/etc','/tmp'])php.mkdirTree(path);
const read = name => fs.readFileSync(new URL('../'+name,import.meta.url),'utf8');
const platform='pfsense';
let src=read('lib/recovery.php');
php.writeFile('/core.php',read('lib/core.php').replace("'/conf/pf-start'","'/vault'").replace("require_once(__DIR__ . '/presentation.php');",'')
    .replace('function record_action(', 'function original_record_action('));
php.writeFile('/etc/master.passwd','private-reference');
php.writeFile('/etc/version','fixture');
php.writeFile('/management.php', read('lib/management.php').replace(/^require_once.*$/gm,''));
php.writeFile('/native.php',String.raw`<?php
function lock($n,$mode){ $GLOBALS['native_lock']=true; return 7; }
function unlock($key){ $GLOBALS['native_lock']=false; }
function g_get($key){return $key==='cf_conf_path'?'/conf':'/tmp';}
function config_validate($path){return empty($GLOBALS['reject_stage']);}
function safe_write_file($path,$bytes){
    if(empty($GLOBALS['native_lock']))throw new \Exception('Missing native lock');
    return empty($GLOBALS['save_failure']) && file_put_contents($path,$bytes)===strlen($bytes);
}
`);
src += String.raw`
require '/core.php';
require '/management.php';
function fail($s){throw new \RuntimeException($s);}
function posix_geteuid(){return 0;}
function record_action($a,$d=[]){file_put_contents('/vault/actions.jsonl',json_encode([$a,$d])."\n",FILE_APPEND);}
require '/native.php';
function fixture_backup(){return configuration_backup('fixture').'/config.xml';}
`;
const extra='';
// Native entry point/terminal checks are exercised separately in the shell tests.
src=src.replace('function f30r_input(', 'function real_f30r_input(')+String.raw`
function f30r_input($prompt,$hidden=false){
    if(stripos($prompt,'passphrase')!==false && !$hidden)throw new \Exception('Echoed passphrase');
    if(empty($GLOBALS['answers']))throw new \Exception('Unexpected prompt: '.$prompt);
    return array_shift($GLOBALS['answers']);
}
function test_menu(...$answers){
    $GLOBALS['answers']=$answers;ob_start();
    try{
        $plan=f30r_menu('/vault');
        if($plan)f30r_apply(...$plan);
        return ob_get_contents();
    }
    finally{ob_end_clean();}
}
function put_private($p,$s){file_put_contents($p,$s);chmod($p,0600);clearstatcache();}
function ok($v,$label){
    if(!$v)throw new \Exception('FAILED '.$label);
    echo "PASS ".$label."\n";
}
function refuses($fn,$label){
    try{$fn();}catch(\RuntimeException $e){ok(true,$label);return;}
    ok(false,$label);
}
umask(0077);
chmod('/vault',0700);
$pw='a private test passphrase';
$xml='<'.F30R_PLATFORM.'><system><hostname>sample</hostname><user><uid>0</uid><name>admin</name><password>hidden-credential</password></user></system><interfaces><wan><if>em0</if></wan></interfaces></'.F30R_PLATFORM.'>';
$old=str_replace('sample','older',$xml);
$path='/conf/config.xml';
put_private($path,$xml);
`;
async function run(code){
    const r=await php.run({code:code+"\n"});
    if(r.errors || r.exitCode) throw new Error(r.text+"\n"+r.errors);
    return r.text;
}
// Compare one genuine 600,000-round encrypted backup with independent Node crypto.
const output=await run(src+String.raw`
test_menu('1',$pw,$pw);
echo base64_encode(file_get_contents(glob('/vault/recovery/*.f30')[0]));
`);
const bytes=Buffer.from(output,'base64'), prefix=Buffer.from('F30B1\0'+platform+'\0xml\0');
assert.deepEqual(bytes.subarray(0,prefix.length),prefix);
const header=bytes.subarray(0,prefix.length+32), idx=Buffer.alloc(4);
const key=pbkdf2Sync('a private test passphrase',header.subarray(-32,-16),600000,32,'sha256');
const decipher=createDecipheriv('aes-256-gcm',key,Buffer.concat([header.subarray(-16,-8),idx]));
decipher.setAAD(Buffer.concat([header,idx]));
decipher.setAuthTag(bytes.subarray(-16));
assert.match(Buffer.concat([decipher.update(bytes.subarray(header.length,-16)),decipher.final()]).toString(),/hidden-credential/);
console.log('PASS production PBKDF2 and AES-GCM format verified by Node crypto');
// Reduce only the work factor for repeated negative fixtures in WASM.
const results=await run(src.replace('F30R_COST = 600000','F30R_COST = 1000')+String.raw`
foreach(glob('/vault/recovery/*') as $p)unlink($p);
$dir='/vault/recovery';
$base='/vault';
ok(strpos(test_menu('0'),'Encrypt an existing backup')!==false,'visible menu and back');
ok(strpos(test_menu('3'),'No matching')!==false,'empty list');
refuses(fn()=>test_menu('1',$pw,'different'),'mismatched confirmation');
refuses(fn()=>test_menu('1','short','short'),'short passphrase rejected');
ok(count(glob($dir.'/*'))===0,'rejected encryption publishes nothing');
$msg=test_menu('1',$pw,$pw);
$file=glob($dir.'/*.f30')[0];$blob=file_get_contents($file);
ok(!str_contains($blob,'hidden-credential') && !str_contains($msg,$pw),'no plaintext or passphrase in encrypted output');
ok((fileperms($file)&0777)===0600 && (fileperms($dir)&0777)===0700,'private file and directory modes');
refuses(fn()=>test_menu('4','1','wrong passphrase','DECRYPT'),'wrong passphrase rejected');
ok(!glob($dir.'/*.xml') && !glob($dir.'/.partial-*'),'failed decryption cleaned up');
refuses(fn()=>test_menu('3','../config.xml'),'invalid selection refused');
$preview=test_menu('3','1',$pw);
ok(str_contains($preview,'Authenticated') && !str_contains($preview,'hidden-credential') && !glob($dir.'/*.xml'),'redacted verification leaves no plaintext');
foreach([0,strlen($blob)-17,strlen($blob)-1] as $i){
    $tamper=$blob;$tamper[$i]=chr(ord($tamper[$i])^1);put_private($file,$tamper);
    refuses(fn()=>test_menu('5','1',$pw),'tamper rejected at byte '.$i);
}
put_private($file,$blob.'x');refuses(fn()=>test_menu('3','1',$pw),'trailing data rejected');
put_private($file,substr($blob,0,-1));refuses(fn()=>test_menu('3','1',$pw),'truncated tag rejected');
put_private($file,$blob);
test_menu('4','1',$pw,'n');
ok(!glob($dir.'/*.xml'),'decryption cancellation');
test_menu('4','1',$pw,'DECRYPT');
$copy=glob($dir.'/*.xml')[0];
ok(file_get_contents($copy)===$xml && file_get_contents($path)===$xml,'exact private decryption');
unlink($copy);
put_private($path,'<corrupt>');
ok(str_contains(test_menu('3','1',$pw),'Cannot compare'),'verification independent of live XML');
test_menu('4','1',$pw,'DECRYPT');
$separate=glob($dir.'/*.xml')[0];
ok(file_get_contents($separate)===$xml && file_get_contents($path)==='<corrupt>','private recovery when live XML is invalid');
unlink($separate);
put_private($path,$xml);
test_menu('1',$pw,$pw);
$files=glob($dir.'/*.f30');
ok(count($files)===2 && file_get_contents($files[0])!==file_get_contents($files[1]),'fresh salt and nonce');
foreach($files as $p)if($p!==$file)unlink($p);
foreach(['<foo/>','<!DOCTYPE x>'.$xml,'<'.F30R_PLATFORM.'/>',str_replace('<system>','<system/><system>',$xml),substr($xml,0,-6)] as $i=>$bad)
    refuses(fn()=>f30r_xml($bad),'invalid XML rejected '.$i);
put_private($path,$old);
test_menu('5','1',$pw,'yes');
ok(file_get_contents($path)===$old,'untyped confirmation cancels');
$good=f30r_transfer(['path'=>$file,'encrypted'=>true,'type'=>'xml'],null,$pw);
$live=f30r_transfer(f30r_live(),null);
foreach(['admin'=>false,'ha'=>true,'version'=>'999','interfaces'=>['wan'=>'bad']] as $k=>$v){
    $bad=$good;$bad['info'][$k]=$v;
    refuses(fn()=>f30r_guard($bad,$live),'guard '.$k);
}
put_private($path,str_replace('older','race',$old));
refuses(fn()=>f30r_apply($base,$good,$live,'fixture'),'stale preview rejected');
put_private($path,$old);
if(F30R_PLATFORM==='pfsense'){
    mkdir('/vault/management',0700);
    put_private('/vault/management/pending.json','{"phase":"staged"}');
    refuses(fn()=>f30r_apply($base,$good,$live,'fixture'),'pending management trial blocked');
    unlink('/vault/management/pending.json');
    $GLOBALS['reject_stage']=true;
    refuses(fn()=>f30r_apply($base,$good,$live,'fixture'),'native rejection before install');
    ok(file_get_contents($path)===$old && !glob('/conf/config.xml.first30-*'),'native rejection keeps original');
    foreach(f30r_sources('/vault') as $s)unlink($s['path']);
    ok(!f30r_sources('/vault'),'incomplete backup directories excluded');
    unset($GLOBALS['reject_stage']);
    put_private('/tmp/config.cache','old');
}
test_menu('5','1',$pw,'RESTORE '.substr(hash('sha256',$xml),0,8));
ok(file_get_contents($path)===$xml,'confirmed restore replaces only the saved configuration');
$originals=f30r_sources('/vault');$safety=reset($originals);
ok(file_get_contents($safety['path'])===$old,'verified pre-restore safety backup');
if(F30R_PLATFORM==='pfsense')ok(!file_exists('/tmp/config.cache') && !$GLOBALS['native_lock'],'native cache invalidation and unlock');
$beforeCount=count(glob($dir.'/*.f30'));
test_menu('2','1',$pw,$pw);
ok(count(glob($dir.'/*.f30'))===$beforeCount+1 && file_get_contents($safety['path'])===$old,'encrypt existing backup and preserve source');
if(F30R_PLATFORM==='pfsense'){
    put_private($safety['path'],$xml);
    refuses(fn()=>test_menu('2','1',$pw,$pw),'original metadata checksum enforced');
    put_private($safety['path'],$old);
}
put_private($path,$old);$GLOBALS['save_failure']=true;
refuses(fn()=>f30r_apply($base,$good,$live,'fixture'),'native write failure stops restore');
ok(!glob($dir.'/.restore-*'),'private stage cleanup');
$alias=$dir.'/20000101-000000-abcdef12.xml';
symlink($path,$alias);refuses(fn()=>f30r_open($alias),'symbolic link refused');unlink($alias);
put_private($alias,$old);chmod($alias,0644);refuses(fn()=>f30r_open($alias),'unsafe file permissions refused');unlink($alias);
$log=file_get_contents(F30R_PLATFORM==='pfsense'?'/vault/actions.jsonl':$dir.'/actions.jsonl');
ok(!str_contains($log,$pw) && !str_contains($log,'hidden-credential'),'journal excludes secrets');
`+extra);
console.log(results.trim());
console.log(1+(results.match(/^PASS /gm)||[]).length+' recovery checks passed on simulated '+platform+'.');
process.exit(0);
