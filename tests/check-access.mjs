// Execute production access handlers with PHP 8.5 and isolated pfSense API stubs.
import fs from 'node:fs';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import { PHP } from '@php-wasm/universal';
import { loadNodeRuntime } from '@php-wasm/node';

const php = new PHP(await loadNodeRuntime('8.5', { emscriptenOptions: { processId: 619 } }));
for (const path of ['/kit/lib','/conf','/etc','/home','/root','/usr/local/www']) php.mkdirTree(path);
for (const name of fs.readdirSync(new URL('../lib/', import.meta.url)).filter(n => n.endsWith('.php'))) {
  let source = fs.readFileSync(new URL('../lib/' + name, import.meta.url), 'utf8');
  if (name === 'pf-start.php') source = source.split('\ntry {\n    if (php_uname')[0];
  if (name === 'core.php') source = source.replace('function run_command(', 'function unused_run_command(');
  php.writeFile('/kit/lib/' + name, source);
}
const key = (seed, comment = '', options = '', type = 'ssh-ed25519') => {
  const t = Buffer.from(type), n = Buffer.alloc(4), k = Buffer.alloc(4); n.writeUInt32BE(t.length); k.writeUInt32BE(32);
  return (options ? options + ' ' : '') + type + ' ' + Buffer.concat([n,t,k,Buffer.alloc(32,seed)]).toString('base64') + (comment ? ' ' + comment : '');
};
const first = key(1, 'workstation "unfinished comment', 'from="192.0.2.0/24",command="echo ssh-rsa fake"');
const second = key(2, 'backup workstation');
const adminKey = key(3, 'recovery workstation');
const b64 = text => Buffer.from(text).toString('base64');
const config = {system:{user:[
  {name:'admin',uid:'0',scope:'system','bcrypt-hash':'hash-admin',priv:['page-all'],authorizedkeys:b64(adminKey+'\n')},
  {name:'ops',uid:'2001','bcrypt-hash':'hash-ops',priv:['user-shell-access'],authorizedkeys:b64('# keep this comment\n'+first+'\n'+second+'\n')},
  {name:'observer',uid:'2002','bcrypt-hash':'hash-observer',priv:['user-shell-access'],authorizedkeys:''},
  {name:'disabled',uid:'2003','bcrypt-hash':'hash-disabled',priv:['user-shell-access'],disabled:true,authorizedkeys:''},
  {name:'vpn',uid:'2004','bcrypt-hash':'hash-vpn',priv:[],disabled:true,authorizedkeys:''}
],group:[{name:'all'}],webgui:{protocol:'https'}},interfaces:{lan:{if:'hn1'}}};

php.writeFile('/support.php', String.raw`<?php
namespace {
 if(!function_exists('posix_getlogin')){function posix_getlogin(){return false;}}
 function config_get_path($path,$default=null){$v=$GLOBALS['config'];if($path==='')return $v;foreach(explode('/',$path)as$k){if(!is_array($v)||!array_key_exists($k,$v))return $default;$v=$v[$k];}return $v;}
 function config_set_path($path,$value){$v=&$GLOBALS['config'];foreach(explode('/',$path)as$k){if(!isset($v[$k]))$v[$k]=[];$v=&$v[$k];}$v=$value;}
 function config_read_file($backup=false,$cache=true){$GLOBALS['config']=json_decode(file_get_contents('/conf/config.xml'),true);return true;}
 function auth_get_authserver($mode){return ['type'=>empty($GLOBALS['fixture']['remote'])?'Local Auth':'ldap'];}
 function write_config($why=''){
  $GLOBALS['writes']++;
  if(isset($GLOBALS['fixture']['save_result']))return $GLOBALS['fixture']['save_result'];
  foreach($GLOBALS['config']['system']['user']as&$u)if(isset($u['disabled']))$u['disabled']='';unset($u);
  file_put_contents('/conf/config.xml',json_encode($GLOBALS['config']));
  return $GLOBALS['config'];
 }
 function index_users(){return array_flip(array_column(config_get_path('system/user',[]),'name'));}
 function local_user_set($user){
  $GLOBALS['sync'][]=$user['name'];
  if(!empty($GLOBALS['fixture']['no_sync']))return;
  $priv=$user['priv']??[];
  foreach(config_get_path('system/group',[])as$g)if(in_array($user['uid'],$g['member']??[])||($g['name']??'')==='all')$priv=array_merge($priv,$g['priv']??[]);
  $lock=true;$shell='/sbin/nologin';
  foreach([['page-all','/bin/tcsh'],['user-shell-access','/bin/tcsh'],['user-copy-files-chroot','/usr/local/sbin/scponlyc'],['user-copy-files','/usr/local/bin/scponly'],['user-ssh-tunnel','/usr/local/sbin/ssh_tunnel_shell'],['user-ipsec-xauth-dialin','/sbin/nologin']]as$p)if(in_array($p[0],$priv,true)){$lock=false;$shell=$p[1];break;}
  if(isset($user['disabled'])||(!empty($user['expires'])&&strtotime($user['expires'])<time())){$lock=true;$shell='/sbin/nologin';}
  if((string)$user['uid']==='0'){$lock=false;$shell='/etc/rc.initial';}
  $out=[];foreach(file('/etc/master.passwd',FILE_IGNORE_NEW_LINES)as$line){$f=explode(':',$line);if($f[0]===$user['name']){$f[1]=($lock?'*LOCKED*':'').$user['bcrypt-hash'];$f[9]=$shell;if(!empty($GLOBALS['fixture']['change_gid']))$f[3]='123';}$out[]=implode(':',$f);}
  file_put_contents('/etc/master.passwd',implode("\n",$out)."\n");
  $home=(string)$user['uid']==='0'?'/root':'/home/'.$user['name'];
  if(!is_dir($home.'/.ssh'))mkdir($home.'/.ssh',0700,true);
  file_put_contents($home.'/.ssh/authorized_keys',!empty($GLOBALS['fixture']['bad_keys'])?'wrong':base64_decode($user['authorizedkeys']??''));
 }
}
namespace PFStart {
 function php_uname($kind='a'){return $kind==='s'?'FreeBSD':'amd64';}
 function posix_geteuid(){return 0;}
 function posix_getlogin(){return $GLOBALS['fixture']['login']??false;}
 function getmypid(){return 619;}
 function getenv($name){return $name==='PF_START_TTY'?'/dev/ttyv0':($name==='COLUMNS'?'100':'');}
 function openlog(...$args){}
 function syslog(...$args){}
 function closelog(){}
 function stream_isatty($stream){return $GLOBALS['fixture']['isatty']??true;}
 function fgets($stream,$length=null){return array_shift($GLOBALS['input'])??false;}
 function function_exists($name){return ($GLOBALS['fixture']['missing_api']??'')===$name?false:\function_exists($name);}
 function run_command($args,$interactive=false){
  $GLOBALS['commands'][]=$args;
  if(basename($args[0])==='who')return [0,$GLOBALS['fixture']['who']??"admin ttyv0 console\n",''];
  if(basename($args[0])==='ps')return [0,$GLOBALS['fixture']['ps']??"619 618 0 v0 php\n618 1 0 v0 sh\n",''];
  if(isset($args[1])&&strpos($args[1],'pf-start.sh')!==false){$GLOBALS['children'][]=array_slice($args,2);return [!empty($GLOBALS['fixture']['preview_fail'])?1:0,'',''];}
  return [0,'',''];
 }
}
`);

async function run(code, {disk=config, fixture={}, input=[]}={}) {
  const settings = b64(JSON.stringify({disk,fixture,input:input.map(x=>x+'\n')}));
  const setup = `<?php
if(!defined('STDIN'))define('STDIN',fopen('php://stdin','r'));
if(!defined('STDOUT'))define('STDOUT',fopen('php://stdout','w'));
if(!defined('STDERR'))define('STDERR',fopen('php://stderr','w'));
$settings=json_decode(base64_decode('${settings}'),true);
$GLOBALS['config']=$settings['disk'];$GLOBALS['fixture']=$settings['fixture'];$GLOBALS['input']=$settings['input'];
$GLOBALS['writes']=0;$GLOBALS['sync']=[];$GLOBALS['commands']=[];$GLOBALS['children']=[];
function cleanup_access_fixture($p){if(!is_dir($p))return;foreach(scandir($p)as$n){if($n==='.'||$n==='..')continue;$v=$p.'/'.$n;if(is_dir($v)&&!is_link($v)){cleanup_access_fixture($v);rmdir($v);}else unlink($v);}}
cleanup_access_fixture('/conf');cleanup_access_fixture('/home');cleanup_access_fixture('/root');
file_put_contents('/conf/config.xml',json_encode($settings['disk']));file_put_contents('/etc/version','SIMULATED');file_put_contents('/etc/group',"wheel:*:0:root,admin\n");
$passwd=['root:hash-admin:0:0::0:0:root:/root:/bin/sh','toor:*:0:0::0:0:toor:/root:/bin/sh'];
foreach($settings['disk']['system']['user']as$u){
 $zero=(string)$u['uid']==='0';$home=$zero?'/root':'/home/'.$u['name'];
 if(!is_dir($home.'/.ssh'))mkdir($home.'/.ssh',0700,true);
 file_put_contents($home.'/.ssh/authorized_keys',base64_decode($u['authorizedkeys']??''));
 $locked=!$zero&&(isset($u['disabled'])||empty($u['priv']));
 $passwd[]=implode(':',[$u['name'],($locked?'*LOCKED*':'').$u['bcrypt-hash'],$u['uid'],$zero?'0':'65534','','0','0',$u['name'],$home,$zero?'/etc/rc.initial':($locked?'/sbin/nologin':'/bin/tcsh')]);
}
file_put_contents('/etc/master.passwd',implode("\n",$passwd)."\n");
require('/support.php');require('/kit/lib/pf-start.php');require('/kit/lib/access-menu.php');
$GLOBALS['FIREWALL_CLI_FORMAT']='json';
try { ${code} }catch(\\Throwable $error){echo "\\nEXPECTED_ERROR:",$error->getMessage();}
echo "\\n__META__",json_encode(['config'=>$GLOBALS['config'],'disk'=>json_decode(file_get_contents('/conf/config.xml'),true),'writes'=>$GLOBALS['writes'],'sync'=>$GLOBALS['sync'],'commands'=>$GLOBALS['commands'],'children'=>$GLOBALS['children'],'passwd'=>file_get_contents('/etc/master.passwd'),'ops_keys'=>file_get_contents('/home/ops/.ssh/authorized_keys'),'actions'=>is_file('/conf/pf-start/actions.jsonl')?file_get_contents('/conf/pf-start/actions.jsonl'):'','backups'=>glob('/conf/pf-start/runs/*/config.xml')]);`;
  const response = await php.run({code:setup});
  if(response.errors)throw new Error(response.errors+'\n'+response.text);
  assert.equal(response.exitCode,0,response.text);
  const [output,meta]=response.text.split('\n__META__');
  return {output,meta:JSON.parse(meta)};
}
let count=0;
function ok(value,label){assert.ok(value,label);count++;console.log('PASS',label);}
const unchanged = r => r.meta.writes===0 && r.meta.sync.length===0 && r.meta.backups.length===0;
const clone=()=>structuredClone(config);

let r=await run(`echo json_encode(PFStart\\access_users_inventory());`);
let rows=JSON.parse(r.output);
ok(rows.find(x=>x.user==='admin').can_disable===false && rows.find(x=>x.user==='toor').can_disable===false,'UID-0 and OS-only accounts remain visible and protected');
ok(rows.find(x=>x.user==='ops').can_disable && rows.find(x=>x.user==='disabled').can_enable,'user list provides actionable states and numbered rows');
r=await run(`echo json_encode(PFStart\\access_users_inventory());`,{fixture:{login:'ops'}});
ok(!JSON.parse(r.output).find(x=>x.user==='ops').can_disable,'current login name is protected');
r=await run(`echo json_encode(PFStart\\access_users_inventory());`,{fixture:{ps:'619 618 0 v0 php\n618 617 0 v0 sudo\n617 1 2001 p1 tcsh\n'}});
ok(!JSON.parse(r.output).find(x=>x.user==='ops').can_disable,'original user is protected through sudo ancestry');
r=await run(`PFStart\\access_change('users',true,['--user'=>['ops','observer']]);`);
ok(unchanged(r)&&r.output.includes('Disable account'),'multi-user preview changes no configuration, OS state or backups');
r=await run(`PFStart\\access_change('users',true,['--user'=>['ops'],'--apply'=>true]);`);
ok(unchanged(r)&&r.output.includes('--console-ready'),'disabling requires explicit console readiness');
r=await run(`PFStart\\access_change('users',true,['--user'=>['ops','observer'],'--apply'=>true,'--console-ready'=>true]);`);
ok(r.meta.writes===1&&r.meta.sync.join(',')==='ops,observer'&&r.meta.backups.length===1,'multi-user apply saves once, backs up and synchronizes exactly selected users');
ok(r.meta.disk.system.user[1].disabled===''&&r.meta.passwd.includes('ops:*LOCKED*hash-ops'),'native XML empty disabled flags verify correctly against native OS locks');
ok(!('disabled'in r.meta.disk.system.user[0])&&r.meta.disk.system.user[3].disabled==='','unselected user settings are retained');
ok(r.meta.actions.includes('access-change-verified')&&!r.meta.actions.includes('hash-ops'),'action evidence records verification without password hashes');
r=await run(`PFStart\\access_change('users',false,['--user'=>['disabled'],'--apply'=>true]);`);
ok(!('disabled'in r.meta.disk.system.user[3])&&r.meta.passwd.includes('disabled:hash-disabled:2003')&&!r.output.includes('EXPECTED_ERROR'),'re-enable verifies the restored shell account without changing its password');
r=await run(`PFStart\\access_change('users',false,['--user'=>['vpn'],'--apply'=>true]);`);
ok(!('disabled'in r.meta.disk.system.user[4])&&r.meta.passwd.includes('vpn:*LOCKED*hash-vpn'),'enabling a GUI/VPN-only account does not invent shell access');
for (const names of [['admin','ops'],['toor'],['missing']]) {
 r=await run(`PFStart\\access_change('users',true,['--user'=>${JSON.stringify(names).replaceAll('"',"'")},'--apply'=>true,'--console-ready'=>true]);`);
 ok(unchanged(r)&&r.output.includes('EXPECTED_ERROR'),'protected/missing selection refuses the entire batch: '+names.join(','));
}
const lastAdmin=clone();lastAdmin.system.user[0].disabled=true;lastAdmin.system.user[1].priv=['page-all'];
r=await run(`PFStart\\access_change('users',true,['--user'=>['ops'],'--apply'=>true,'--console-ready'=>true]);`,{disk:lastAdmin});
ok(unchanged(r)&&r.output.includes('last enabled'),'last enabled local administrator cannot be disabled');
for(const fixture of [{remote:true},{missing_api:'local_user_set'}]) {
 r=await run(`PFStart\\access_change('users',true,['--user'=>['ops'],'--apply'=>true,'--console-ready'=>true]);`,{fixture});
 ok(unchanged(r)&&r.output.includes('EXPECTED_ERROR'),'remote authentication or missing native handler refuses before mutation');
}
const ha=clone();ha.hasync={adminsync:'on'};
r=await run(`PFStart\\access_change('users',true,['--user'=>['ops'],'--apply'=>true,'--console-ready'=>true]);`,{disk:ha});
ok(unchanged(r)&&r.output.includes('HA peers'),'HA synchronization blocks access changes');
r=await run(`$h=PFStart\\access_config_hash();file_put_contents('/conf/config.xml',file_get_contents('/conf/config.xml')." ");PFStart\\access_change('users',true,['--user'=>['ops'],'--expect-config'=>[$h],'--apply'=>true,'--console-ready'=>true]);`);
ok(unchanged(r)&&r.output.includes('changed after selection'),'stale configuration selections refuse before changing accounts');
r=await run(`PFStart\\save_json(PFStart\\pending_path(),['phase'=>'staged','deadline'=>time()+300]);PFStart\\access_change('users',true,['--user'=>['ops'],'--apply'=>true,'--console-ready'=>true]);`);
ok(unchanged(r)&&r.output.includes('pending management trial'),'access changes cannot overlap a management trial');
for(const result of [false,-1]) {
 r=await run(`PFStart\\access_change('users',true,['--user'=>['ops'],'--apply'=>true,'--console-ready'=>true]);`,{fixture:{save_result:result}});
 ok(r.meta.writes===1&&!r.meta.sync.length&&r.meta.actions.includes('needs-review')&&!r.meta.actions.includes('access-change-verified'),'false/negative native save result stops synchronization: '+result);
}
r=await run(`PFStart\\access_change('users',true,['--user'=>['ops'],'--apply'=>true,'--console-ready'=>true]);`,{fixture:{no_sync:true}});
ok(r.meta.actions.includes('needs-review')&&!r.meta.actions.includes('access-change-verified')&&r.output.includes('lock/shell'),'silent native lock failure cannot report success');
r=await run(`PFStart\\access_change('users',false,['--user'=>['disabled'],'--apply'=>true]);`,{fixture:{no_sync:true}});
ok(r.output.includes('lock/shell')&&!r.meta.actions.includes('access-change-verified'),'silent native unlock failure cannot report success');

r=await run(`echo json_encode(PFStart\\ssh_keys_inventory());`);
rows=JSON.parse(r.output);
ok(rows.length===3&&rows.every(x=>x.selectable),'key inventory includes root/admin and all configured users, excluding ordinary comments');
const blob=Buffer.from(first.split(' ssh-ed25519 ')[1].split(' ')[0],'base64');
const fingerprint='SHA256:'+crypto.createHash('sha256').update(blob).digest('base64').replace(/=+$/,'');
ok(rows.find(x=>x.user==='ops').fingerprint===fingerprint,'displayed fingerprints use the OpenSSH SHA256 key-blob format');
ok(rows.find(x=>x.user==='ops').options_present&&rows.find(x=>x.user==='ops').comment==='workstation "unfinished comment','quoted options and arbitrary comment quotes parse without losing the true key');
ok(!r.output.includes(blob.toString('base64'))&&!r.output.includes('echo ssh-rsa fake'),'inventory never prints full key blobs or forced-command options');
r=await run(`$rows=PFStart\\ssh_keys_inventory(['ops']);PFStart\\access_change('keys',true,['--key'=>[$rows[0]['key_id']],'--console-ready'=>true,'--apply'=>true]);`);
ok(r.meta.ops_keys.includes('# pf-start-disabled-key-v1:')&&r.meta.ops_keys.includes(second)&&r.meta.ops_keys.startsWith('# keep this comment\n'),'key disable retains an undo marker and preserves unselected lines/comments');
ok(!r.meta.ops_keys.includes(first)&&r.meta.sync.join(',')==='ops'&&!r.output.includes('EXPECTED_ERROR'),'only the selected key entry and owner are synchronized');
r=await run(`$rows=PFStart\\ssh_keys_inventory(['ops']);PFStart\\access_change('keys',true,['--key'=>[$rows[0]['key_id']],'--console-ready'=>true,'--apply'=>true]);$rows=PFStart\\ssh_keys_inventory(['ops']);PFStart\\access_change('keys',false,['--key'=>[$rows[0]['key_id']],'--apply'=>true]);`);
ok(r.meta.ops_keys===Buffer.from(config.system.user[1].authorizedkeys,'base64').toString()&&!r.output.includes('EXPECTED_ERROR'),'disable then re-enable restores the original key options and comments');
r=await run(`$rows=PFStart\\ssh_keys_inventory(['ops']);PFStart\\access_change('keys',true,['--key'=>array_column($rows,'key_id'),'--console-ready'=>true,'--apply'=>true]);echo json_encode(PFStart\\ssh_keys_inventory(['ops']));echo '__DIGESTS__',json_encode(PFStart\\account_inventory()['ops']['authorized_key_line_sha256']);`);
ok(!r.meta.ops_keys.includes('ssh-ed25519 ')&&r.output.includes('"disabled":true'),'disabling all selected keys leaves only comments and reversible disabled entries');
ok(r.output.endsWith('__DIGESTS__[]'),'disabled markers and ordinary comments do not inflate the audit active-key count');
r=await run(`$rows=PFStart\\ssh_keys_inventory(['admin']);PFStart\\access_change('keys',true,['--key'=>[$rows[0]['key_id']],'--console-ready'=>true,'--apply'=>true]);`);
ok(r.meta.sync.join(',')==='admin'&&!r.output.includes('EXPECTED_ERROR')&&r.meta.passwd.includes('root:hash-admin'),'admin key changes preserve root password state');
r=await run(`$rows=PFStart\\ssh_keys_inventory(['ops']);PFStart\\access_change('keys',true,['--key'=>[$rows[0]['key_id']],'--apply'=>true]);`);
ok(unchanged(r)&&r.output.includes('--console-ready'),'key disable also requires console readiness');
r=await run(`$rows=PFStart\\ssh_keys_inventory(['ops']);$u=$GLOBALS['config']['system']['user'];$u[1]['authorizedkeys']=base64_encode("# inserted\n".base64_decode($u[1]['authorizedkeys']));$GLOBALS['config']['system']['user']=$u;write_config();$GLOBALS['writes']=0;PFStart\\access_change('keys',true,['--key'=>[$rows[0]['key_id']],'--console-ready'=>true,'--apply'=>true]);`);
ok(unchanged(r)&&r.output.includes('Key is absent or changed'),'line insertion cannot redirect an old key ID to a different entry');
const duplicates=clone();duplicates.system.user[0].authorizedkeys=b64(first+'\n');
r=await run(`$rows=PFStart\\ssh_keys_inventory(['ops']);PFStart\\access_change('keys',true,['--key'=>[$rows[0]['key_id']]]);`,{disk:duplicates});
ok(r.output.includes('"remaining_active_copies": 1'),'preview identifies the same credential still active in another entry');
r=await run(`$rows=PFStart\\ssh_keys_inventory();$keys=[];foreach($rows as$row)if($row['other_active_copies'])$keys[]=$row['key_id'];PFStart\\access_change('keys',true,['--key'=>$keys]);`,{disk:duplicates});
ok(!r.output.includes('"remaining_active_copies": 1')&&r.output.includes('"remaining_active_copies": 0'),'duplicate counts account for every selected entry in the batch');
for (const failure of ['bad_keys','change_gid']) {
 r=await run(`$rows=PFStart\\ssh_keys_inventory(['ops']);PFStart\\access_change('keys',true,['--key'=>[$rows[0]['key_id']],'--console-ready'=>true,'--apply'=>true]);`,{fixture:{[failure]:true}});
 ok(r.meta.actions.includes('needs-review')&&!r.meta.actions.includes('access-change-verified'),'unexpected native key/account changes cannot report success: '+failure);
}
for(const change of [
 `file_put_contents('/home/ops/.ssh/authorized_keys','unexpected OS-only key');`,
 `file_put_contents('/etc/master.passwd',str_replace('hash-ops','different-hash',file_get_contents('/etc/master.passwd')));`,
 `unlink('/home/ops/.ssh/authorized_keys');symlink('/conf/config.xml','/home/ops/.ssh/authorized_keys');`
]) {
 r=await run(`${change}$rows=PFStart\\ssh_keys_inventory(['ops']);PFStart\\access_change('keys',true,['--key'=>[$rows[0]['key_id']],'--console-ready'=>true,'--apply'=>true]);`);
 ok(unchanged(r)&&r.output.includes('EXPECTED_ERROR'),'unsafe runtime key path/hash mismatch refuses before synchronization');
}
const malformed=clone();malformed.system.user[1].authorizedkeys=b64('not an SSH key\n');
r=await run(`echo json_encode(PFStart\\ssh_keys_inventory(['ops']));`,{disk:malformed});
ok(JSON.parse(r.output)[0].selectable===false,'unrecognized non-comment lines stay visible for manual review');
const invalid=clone();invalid.system.user[1].authorizedkeys='%%%';
r=await run(`echo json_encode(PFStart\\ssh_keys_inventory());`,{disk:invalid});
ok(r.output.includes('Invalid or oversized'),'invalid base64 configuration is not silently erased');
for(const type of ['sk-ssh-ed25519@openssh.com','sk-ssh-ed25519-cert-v01@openssh.com','ssh-rsa-cert-v01@openssh.com']) {
 r=await run(`echo json_encode(PFStart\\ssh_key_metadata(base64_decode('${b64(key(5,'token','',type))}')));`);
 ok(JSON.parse(r.output).type===type,'hardware/security-key and certificate type parsed: '+type);
}
r=await run(`echo json_encode(PFStart\\access_selection('2, 1 2',[['number'=>1,'user'=>'a'],['number'=>2,'user'=>'b']]));`);
ok(JSON.parse(r.output).map(x=>x.user).join(',')==='b,a','number selection accepts spaces/commas and deduplicates');
for(const value of ['1; reboot','$(touch proof)','1 9','-1','1-3']) {
 r=await run(`PFStart\\access_selection(base64_decode('${b64(value)}'),[['number'=>1]]);`);
 ok(unchanged(r)&&r.output.includes('EXPECTED_ERROR'),'invalid/missing selection runs no command: '+value);
}
r=await run(`PFStart\\access_menu(['--kind','users']);`,{input:['1','3,4','y','0']});
ok(r.meta.children.length===2&&r.meta.children[0][0]==='users-disable'&&r.meta.children[0].includes('ops')&&r.meta.children[0].includes('observer'),'numbered user menu previews the exact selected names');
ok(!r.meta.children[0].includes('--apply')&&r.meta.children[1].includes('--apply')&&r.meta.children[1].includes('--console-ready')&&r.meta.children[1].includes('--expect-config'),'apply uses the same snapshot and selection after console confirmation');
ok(unchanged(r),'interactive selector never writes configuration or backups itself');
r=await run(`PFStart\\access_menu(['--kind','keys']);`,{input:['1','2','n','0']});
ok(r.meta.children.length===1&&r.meta.children[0][0]==='keys-disable'&&!r.meta.children[0].includes('--apply'),'key menu cancellation runs preview only');
r=await run(`PFStart\\access_menu(['--kind','users']);`,{fixture:{preview_fail:true},input:['1','3','0']});
ok(r.meta.children.length===1&&!r.meta.children[0].includes('--apply'),'failed child preview never reaches apply');
r=await run(`PFStart\\access_menu(['--kind','users']);`,{input:['1','1,3','0']});
ok(!r.meta.children.length&&r.output.includes('protected'),'mixed protected user selection invokes no child');
r=await run(`PFStart\\access_menu(['--kind','users']);`,{fixture:{isatty:false}});
ok(r.output.includes('interactive terminal')&&!r.meta.children.length,'interactive selector refuses redirected terminal input');
r=await run(`$GLOBALS['FIREWALL_CLI_FORMAT']='table';PFStart\\output_json(PFStart\\ssh_keys_inventory());`);
ok(r.output.includes('SHA256:')&&r.output.includes('recovery workstation')&&r.output.includes('Key 1 ID:'),'readable key table retains full fingerprints and CLI selection IDs');
console.log(`${count} access checks passed with PHP 8.5 and simulated pfSense APIs.`);
process.exit(0);
