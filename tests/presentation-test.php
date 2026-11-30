<?php
require_once(__DIR__ . '/../lib/presentation.php');

$checks = 0;
function present_check($condition, $message) {
    global $checks;
    if (!$condition) { throw new RuntimeException($message); }
    $checks++;
}
function capture_output($callback) {
    ob_start();
    try { $callback(); return ob_get_contents(); }
    finally { ob_end_clean(); }
}
function fits_console($output, $limit) {
    foreach (explode("\n", $output) as $line) { if (strlen($line) > $limit) { return false; } }
    return true;
}

putenv('COLUMNS=80');
$arguments = FirewallCli\output_arguments(['services']);
present_check($arguments === ['services'] && !FirewallCli\json_mode(), 'tables are the default');
$arguments = FirewallCli\output_arguments(['services','--json']);
present_check($arguments === ['services'] && FirewallCli\json_mode(), 'JSON mode preserves command arguments');
$failed = false;
try { FirewallCli\output_arguments(['audit','--json','--json']); } catch (RuntimeException $error) { $failed = true; }
present_check($failed, 'duplicate output flags fail');
FirewallCli\output_arguments([]);
$key = '0123456789abcdef';
$services = [['key'=>$key,'name'=>'unbound','running'=>true,'description'=>str_repeat('A long useful description ',9)],
    ['key'=>'fedcba9876543210','name'=>'openvpn','running'=>false,'description'=>'VPN endpoint']];
$output = capture_output(function () use ($services) { FirewallCli\render($services, 'Services'); });
present_check(strpos($output, 'Service') !== false && strpos($output, 'Running') !== false && strpos($output, 'Stopped') !== false, 'service status is readable');
present_check(strpos($output, $key) !== false && strpos($output, 'fedcba9876543210') !== false, 'selection keys stay intact');
present_check(fits_console($output, 78), 'long service descriptions fit an 80-column console');
$account = ['name'=>'admin','kind'=>'managed','uid'=>'0','privileged'=>true,'known_default'=>true,
    'disabled'=>false,'expired'=>false,'locked'=>false,'groups'=>['admins','all'],
    'privileges'=>['page-all'],'reasons'=>['UID-0 administrator'], 'authorized_key_line_sha256'=>[str_repeat('a',64)]];
$output = capture_output(function () use ($account) { FirewallCli\render(['accounts'=>['admin'=>$account],'competition_default_supplied'=>true]); });
present_check(strpos($output, 'Account') !== false && strpos($output, 'Active') !== false && strpos($output, 'Default') !== false, 'account flags use a summary table');
present_check(strpos($output, 'page-all') !== false && strpos($output, 'UID-0 administrator') !== false, 'privilege reasons remain visible');
present_check(strpos($output, 'Provided default supplied') !== false, 'legacy field names receive neutral display labels');
present_check(fits_console($output, 78), 'account details wrap without overflowing');
$output = capture_output(function () { FirewallCli\render([['target'=>'192.0.2.1:443','reachable'=>true,'error'=>''],['target'=>'192.0.2.2:22','reachable'=>false,'error'=>'Connection refused']]); });
present_check(strpos($output, 'PASS') !== false && strpos($output, 'FAIL') !== false && strpos($output, 'Connection refused') !== false, 'connectivity results are explicit');
$output = capture_output(function () { FirewallCli\render(['nested'=>['cidr'=>'192.0.2.0/24'],'items'=>['one','two'],'empty'=>[],'optional'=>null]); });
present_check(strpos($output, '192.0.2.0/24') !== false && strpos($output, 'one') !== false && strpos($output, '(none)') !== false && strpos($output, '(not set)') !== false, 'nested and empty values stay readable');
$output = capture_output(function () { FirewallCli\render(['note'=>"hello\x1b[31m\x07\rworld"]); });
present_check(strpos($output, "\x1b") === false && strpos($output, "\x07") === false && strpos($output, "\r") === false, 'terminal controls are neutralized');
$output = capture_output(function () { FirewallCli\render(['name'=>'Café 雪']); });
present_check(preg_match('//u', $output) === 1 && strpos($output, 'Café 雪') !== false, 'UTF-8 text stays valid');
$long = str_repeat('KEEPTHISVALUE',20);
$output = capture_output(function () use ($long) { FirewallCli\table(['Value'], [[$long]]); });
present_check(strpos(str_replace("\n", '', $output), $long) !== false, 'long unbroken values are wrapped rather than discarded');
putenv('COLUMNS=40');
$output = capture_output(function () use ($services) { FirewallCli\render($services); });
present_check(fits_console($output, 38) && strpos($output, $key) !== false, 'narrow consoles use vertical records while retaining keys');
putenv('COLUMNS=80');
$output = capture_output(function () { FirewallCli\render([['name'=>'first'],['name'=>'second','extra'=>'kept']]); });
present_check(strpos($output, 'second') !== false && strpos($output, 'kept') !== false, 'mixed record fields are retained');
$output = capture_output(function () { FirewallCli\render([['key'=>'0123456789abcdef','name'=>'service','running'=>true],['key'=>'other','extra'=>'retained']]); });
present_check(strpos($output, 'retained') !== false && strpos($output, 'other') !== false, 'incomplete service-like records fall back without losing fields');
$output = capture_output(function () { FirewallCli\render([[]]); });
present_check(strpos($output, 'empty records') !== false, 'empty records are explicit');
echo $checks, " presentation checks passed.\n";
