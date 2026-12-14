<?php
namespace PFStart;
const F30R_PLATFORM = 'pfsense';

function f30r_sources($base) {
    $found = [];
    $dir = $base.'/runs';
    if (!file_exists($dir)) return $found;
    foreach (scandir(f30r_dir($dir)) as $id) {
        if (!preg_match('/^[0-9]{8}-[0-9]{6}-[a-f0-9]{8}$/D',$id)) continue;
        $root = f30r_dir($dir.'/'.$id);
        if (!is_file($root.'/config.xml') || is_link($root.'/config.xml')) continue;
        $found[$id.'/config.xml'] = ['path'=>$root.'/config.xml','type'=>'xml',
            'encrypted'=>false,'metadata'=>$root.'/metadata.json'];
    }
    return $found;
}

function f30r_lock($base) {
    // FreeBSD lockf(1) uses flock(2). Do not block a rollback while prompting.
    $fp = @fopen('/var/run/pf-start.lock','c');
    if (!$fp || !flock($fp, LOCK_EX|LOCK_NB)) f30r_error('Another First30 operation is running.');
    require_no_management_trial();
    return $fp;
}

function f30r_log($action,$label) { record_action($action, ['file'=>$label]); }

function f30r_install($base, $result, $before, $label) {
    foreach (['lock','unlock','safe_write_file','g_get','config_validate'] as $fn)
        if (!function_exists($fn)) f30r_error('Native configuration API is unavailable. Use the private XML copy and console recovery.');
    $path = g_get('cf_conf_path').'/config.xml';
    $cache = g_get('tmp_path').'/config.cache';
    if (realpath($path) !== realpath('/conf/config.xml')) f30r_error('Unexpected configuration path.');
    $key = lock('config', LOCK_EX);
    if (!isset($key) || $key === false) f30r_error('Cannot lock the native configuration.');
    try {
        f30r_assert_hash($path, $before);
        $safety = configuration_backup('before full configuration recovery');
        f30r_assert_hash($safety.'/config.xml', $before);
        f30r_log('configuration-restore-start', $label);
        f30r_assert_hash($path, $before);
        // Stage beside config.xml with the native writer. Check the complete
        // file before atomically replacing config.xml under the native lock.
        $stage = $path.'.first30-'.bin2hex(random_bytes(12));
        try {
            if (!safe_write_file($stage, $result['data']) || !chmod($stage,0600))
                f30r_error('Could not write the private staging file.');
            f30r_assert_hash($stage, $result['sha256']);
            if (!config_validate($stage)) f30r_error('Native configuration validation failed.');
            f30r_assert_hash($path, $before);
            $original = stat($path);
            if (!$original || (filegroup($stage) !== $original['gid'] && !chgrp($stage,$original['gid'])) ||
                !chmod($stage,($original['mode'] & 0640) | 0600)) f30r_error('Cannot secure the replacement configuration.');
            if ((file_exists($cache) || is_link($cache)) && !unlink($cache))
                f30r_error('Could not invalidate the native configuration cache.');
            if (!rename($stage,$path)) f30r_error('Could not install the validated configuration.');
            f30r_assert_hash($path, $result['sha256']);
            if (function_exists('fsync')) {
                $directory = @fopen(dirname($path), 'r');
                if (!$directory || !fsync($directory))
                    f30r_error('Configuration replaced but directory sync failed. Verify from the console.');
                fclose($directory);
            }
        } finally {
            foreach ([$stage, $stage.'.'.getmypid()] as $tmp)
                if (file_exists($tmp)) @unlink($tmp);
        }
    } finally { unlock($key); }
}

// First30 v1. The platform, file type, size and block number are authenticated.
// One fresh salt and nonce prefix per file. Never accept a partial or extra block.
const F30R_BLOCK = 1048576;
const F30R_COST = 600000;
function f30r_error($message) { throw new \RuntimeException($message); }

function f30r_limit($type) {
    if ($type === 'xml') return 16 * 1024 * 1024;
    if (F30R_PLATFORM === 'opnsense' && $type === 'json') return 16 * 1024 * 1024;
    if (F30R_PLATFORM === 'opnsense' && $type === 'tgz') return 12 * 1024 * 1024 * 1024;
    f30r_error('Unknown backup format.');
}

function f30r_read($fp, $size) {
    $bytes = '';
    while (strlen($bytes) < $size) {
        $part = fread($fp, $size - strlen($bytes));
        if ($part === false || $part === '') f30r_error('Incomplete backup or read failure.');
        $bytes .= $part;
    }
    return $bytes;
}

function f30r_write($fp, $bytes) {
    if (fwrite($fp, $bytes) !== strlen($bytes)) f30r_error('Incomplete write. Check free space.');
}

function f30r_key($pass, $salt) {
    if (!function_exists('openssl_pbkdf2') || !function_exists('openssl_encrypt') ||
        !function_exists('openssl_decrypt') || !in_array('aes-256-gcm', openssl_get_cipher_methods(), true)) {
        f30r_error('PHP OpenSSL with AES-256-GCM and PBKDF2 is required. No plaintext fallback.');
    }
    if (strlen($pass) < 12 || strlen($pass) > 512 || strpbrk($pass, "\0\r\n") !== false)
        f30r_error('Use a unique backup passphrase of 12 to 512 bytes on one line.');
    $key = openssl_pbkdf2($pass, $salt, 32, F30R_COST, 'sha256');
    if (!is_string($key) || strlen($key) !== 32) f30r_error('Could not derive an encryption key.');
    return $key;
}

// A null output verifies without writing a plaintext copy. XML/JSON are bounded
// and retained only long enough for validation. Archives are always streamed.
function f30r_process($in, $out, $type, $mode, $pass = null) {
    if (!in_array($mode, ['plain','encrypt','decrypt'], true)) f30r_error('Invalid operation.');
    $size = fstat($in)['size'];
    $prefix = "F30B1\0" . F30R_PLATFORM . "\0" . $type . "\0";
    $limit = f30r_limit($type);
    if ($mode === 'decrypt') {
        $header = f30r_read($in, strlen($prefix) + 32);
        if (substr($header, 0, strlen($prefix)) !== $prefix)
            f30r_error('Wrong platform, file type or backup version.');
        $salt = substr($header, -32, 16);
        $nonce = substr($header, -16, 8);
        $length = unpack('J', substr($header, -8))[1];
        if ($length < 1 || $length > $limit ||
            $size !== strlen($header) + $length + 16 * (int)ceil($length / F30R_BLOCK))
            f30r_error('Truncated, oversized or malformed backup.');
    } else {
        $length = $size;
        if ($length < 1 || $length > $limit) f30r_error('Empty or oversized backup.');
        if ($mode === 'encrypt') {
            $salt = random_bytes(16);
            $nonce = random_bytes(8);
            $header = $prefix . $salt . $nonce . pack('J', $length);
        }
    }
    if ($mode !== 'plain') $key = f30r_key($pass, $salt);
    if ($mode === 'encrypt') f30r_write($out, $header);
    $hash = hash_init('sha256');
    $data = '';
    for ($i = 0, $left = $length; $left > 0; $left -= $n, $i++) {
        $n = min(F30R_BLOCK, $left);
        $index = pack('N', $i);
        $block = f30r_read($in, $n);
        if ($mode === 'decrypt') {
            $tag = f30r_read($in, 16);
            $block = openssl_decrypt($block, 'aes-256-gcm', $key, OPENSSL_RAW_DATA,
                $nonce . $index, $tag, $header . $index);
            if ($block === false) f30r_error('Authentication failed. Check the passphrase and backup integrity.');
        }
        hash_update($hash, $block);
        if ($type !== 'tgz') $data .= $block;
        if ($mode === 'encrypt') {
            $block = openssl_encrypt($block, 'aes-256-gcm', $key, OPENSSL_RAW_DATA,
                $nonce . $index, $tag, $header . $index, 16);
            if ($block === false || strlen($tag) !== 16) f30r_error('Encryption failed.');
            $block .= $tag;
        }
        if ($out !== null) f30r_write($out, $block);
    }
    if (fread($in, 1) !== '' || !feof($in)) f30r_error('Input changed during the operation.');
    return ['data'=>$data, 'sha256'=>hash_final($hash), 'bytes'=>$length];
}

function f30r_dir($path, $create = false) {
    clearstatcache(true, $path);
    if ($create && !file_exists($path) && !is_link($path) && !mkdir($path, 0700))
        f30r_error('Cannot create the private recovery directory.');
    $s = @lstat($path);
    if (!$s || ($s['mode'] & 0170000) !== 0040000 || $s['uid'] !== 0 || ($s['mode'] & 0077))
        f30r_error('Backup directories must be root-owned, mode 0700 and free of links.');
    return $path;
}

function f30r_open($path, $live = false) {
    clearstatcache(true, $path);
    $s = @lstat($path);
    if (!$s || ($s['mode'] & 0170000) !== 0100000 || $s['uid'] !== 0 ||
        $s['nlink'] !== 1 || ($s['mode'] & ($live ? 0022 : 0077)))
        f30r_error('Unsafe backup file. Check owner, permissions and links.');
    $fp = @fopen($path, 'rb');
    if (!$fp) f30r_error('Cannot open the backup.');
    $check = fstat($fp);
    if (!$check || $check['dev'] !== $s['dev'] || $check['ino'] !== $s['ino']) {
        fclose($fp);
        f30r_error('Backup changed during selection.');
    }
    return $fp;
}

function f30r_small($path) {
    $fp = f30r_open($path);
    try {
        if (fstat($fp)['size'] > 65536) f30r_error('Oversized backup metadata.');
        return stream_get_contents($fp);
    } finally { fclose($fp); }
}

function f30r_xml($bytes) {
    if (!class_exists('DOMDocument') || $bytes === '' || strpos($bytes, "\0") !== false ||
        stripos($bytes, '<!DOCTYPE') !== false || stripos($bytes, '<!ENTITY') !== false)
        f30r_error('Unsafe XML or missing PHP DOM support.');
    $doc = new \DOMDocument();
    $old = libxml_use_internal_errors(true);
    try {
        $ok = $doc->loadXML($bytes, LIBXML_NONET);
    } finally { libxml_clear_errors(); libxml_use_internal_errors($old); }
    if (!$ok || $doc->doctype || $doc->documentElement->tagName !== F30R_PLATFORM)
        f30r_error('Invalid XML or wrong firewall platform.');
    $x = new \DOMXPath($doc);
    if ($x->query('/*/system')->length !== 1 || $x->query('/*/interfaces')->length !== 1 ||
        !$x->query('/*/system/hostname[normalize-space()]')->length ||
        !$x->query('/*/system/user[normalize-space(name) and uid="0"]')->length ||
        !$x->query('/*/interfaces/*/if[normalize-space()]')->length)
        f30r_error('A full configuration with a local UID 0 account and interfaces is required.');
    $interfaces = [];
    foreach ($x->query('/*/interfaces/*/if') as $if) $interfaces[$if->parentNode->tagName] = trim($if->textContent);
    ksort($interfaces);
    $adminIds = ['0'];
    foreach ($x->query('/*/system/group[name="admins" or priv="page-all"]/member') as $members)
        $adminIds = array_merge($adminIds, array_map('trim', explode(',', $members->textContent)));
    $admin = false;
    foreach ($x->query('/*/system/user[normalize-space(name)]') as $user) {
        $uid = trim($x->evaluate('string(uid)', $user));
        if ($uid === '' || (!in_array($uid, $adminIds, true) &&
            !$x->query('priv[.="page-all"] | groupname[.="admins"]', $user)->length)) continue;
        if ($x->query('disabled[.!="0" and .!="off" and .!="false"]', $user)->length) continue;
        foreach ($x->query('bcrypt-hash | sha512-hash | md5-hash | password | authorizedkeys', $user) as $cred) {
            if (preg_match('/^[^*!]/', trim($cred->textContent))) { $admin = true; break 2; }
        }
    }
    $sections = [];
    foreach (['system','interfaces','filter','nat','vpn','openvpn','ipsec','dhcpd','OPNsense','installedpackages'] as $tag) {
        $node = $x->query('/*/'.$tag)->item(0);
        if ($node) $sections[$tag] = hash('sha256', $doc->saveXML($node));
    }
    return ['interfaces'=>$interfaces, 'admin'=>$admin, 'users'=>$x->query('/*/system/user')->length,
        'rules'=>$x->query('/*/filter/rule')->length, 'sections'=>$sections,
        'version'=>trim($x->evaluate('string(/*/version)')),
        'ha'=>(bool)$x->query('/*/hasync/*[(self::synchronizetoip or self::synchronizepeerip or self::pfsyncpeerip or self::pfsyncinterface) and normalize-space() and .!="off" and .!="0"] | /*/hasync/adminsync[.="on" or .="1"] | /*/virtualip/vip[mode="carp"]')->length];
}

function f30r_verify_data($type, $result) {
    if ($type === 'xml') return f30r_xml($result['data']);
    if ($type === 'json') {
        $j = json_decode($result['data'], true);
        if (($j['platform'] ?? '') !== 'OPNsense' || ($j['schema'] ?? '') !== 'first30-opnsense-firewall-1' ||
            !is_array($j['sections'] ?? null)) f30r_error('Unrecognized firewall snapshot.');
    }
    return null;
}

function f30r_id() { return gmdate('Ymd-His') . '-' . bin2hex(random_bytes(4)); }

// Use private staging and a fresh name. No partial file is ever selectable.
function f30r_transfer($entry, $dest, $pass = null, $encrypt = false) {
    $type = $entry['type'];
    $mode = $encrypt ? 'encrypt' : ($entry['encrypted'] ? 'decrypt' : 'plain');
    if ($encrypt && ($entry['encrypted'] || !$dest)) f30r_error('Select a plaintext source.');
    $fp = f30r_open($entry['path'], !empty($entry['current']));
    $out = $partial = null;
    try {
        if ($dest !== null) {
            f30r_dir(dirname($dest));
            $name = dirname($dest) . '/.partial-' . bin2hex(random_bytes(12));
            $out = @fopen($name, 'xb');
            if (!$out) f30r_error('Cannot create the output file.');
            $partial = $name;
            if (!chmod($name, 0600)) f30r_error('Cannot secure the output file.');
        }
        $result = f30r_process($fp, $out, $type, $mode, $pass);
        if (isset($entry['expected']) && !hash_equals($entry['expected'], $result['sha256']))
            f30r_error('Backup checksum mismatch. No output published.');
        $result['info'] = f30r_verify_data($type, $result);
        if ($out) {
            if (!fflush($out) || (function_exists('fsync') && !fsync($out)))
                f30r_error('Could not sync the recovery file.');
            fclose($out);
            $out = null;
            if (file_exists($dest) || is_link($dest) || !rename($partial, $dest))
                f30r_error('Output exists or cannot be published.');
            $partial = null;
        }
        return $result;
    } finally {
        fclose($fp);
        if (is_resource($out)) fclose($out);
        if ($partial !== null) @unlink($partial);
    }
}

function f30r_live() {
    return ['path'=>'/conf/config.xml', 'type'=>'xml', 'encrypted'=>false, 'current'=>true];
}

function f30r_inventory($base, $action) {
    $found = [];
    foreach (scandir(f30r_dir($base.'/recovery')) as $file) {
        if (preg_match('/^[0-9]{8}-[0-9]{6}-[a-f0-9]{8}\.(xml|json|tgz)(\.f30)?$/D', $file, $m)) {
            if (F30R_PLATFORM === 'pfsense' && $m[1] !== 'xml') continue;
            $found[$file] = ['path'=>$base.'/recovery/'.$file, 'type'=>$m[1], 'encrypted'=>isset($m[2])];
        }
    }
    foreach (f30r_sources($base) as $label=>$entry) $found[$label] = $entry;
    $rows = [];
    foreach ($found as $label=>$entry) {
        if (($action === '2' && $entry['encrypted']) || ($action === '4' && !$entry['encrypted']) ||
            ($action === '5' && $entry['type'] !== 'xml')) continue;
        $s = @lstat($entry['path']);
        if (!$s || ($s['mode'] & 0170000) !== 0100000) continue;
        $rows[] = ['label'=>$label, 'mtime'=>$s['mtime'], 'size'=>$s['size']] + $entry;
    }
    usort($rows, function($a,$b) { return [$b['mtime'],$b['label']] <=> [$a['mtime'],$a['label']]; });
    return $rows;
}

function f30r_stty($tty, $setting) {
    $pipes = [];
    $process = proc_open(['/bin/stty', $setting], [$tty, ['pipe','w'], ['file','/dev/null','w']], $pipes);
    if (!$process) f30r_error('Cannot control terminal echo.');
    $output = trim(stream_get_contents($pipes[1]));
    fclose($pipes[1]);
    if (proc_close($process) !== 0) f30r_error('Terminal control failed. Check echo before continuing.');
    return $output;
}

function f30r_input($prompt, $hidden = false) {
    $tty = @fopen('/dev/tty', 'r+');
    if (!$tty || !stream_isatty($tty)) f30r_error('Open an interactive terminal for recovery.');
    $state = null;
    try {
        if ($hidden) {
            $state = f30r_stty($tty, '-g');
            if ($state === '') f30r_error('Cannot save terminal settings.');
            f30r_stty($tty, '-echo');
        }
        // Keep the prompt in order with the OPNsense launcher's line filter.
        if (F30R_PLATFORM === 'opnsense') { echo $prompt, "\n"; flush(); }
        else fwrite($tty, $prompt);
        $line = fgets($tty, 4098);
        if ($line === false || substr($line, -1) !== "\n") f30r_error('Input cancelled or too long.');
        return rtrim($line, "\r\n");
    } finally {
        if ($state) {
            f30r_stty($tty, $state);
            fwrite($tty, "\n");
        }
        fclose($tty);
    }
}

function f30r_select($base, $action) {
    $rows = f30r_inventory($base, $action);
    if (!$rows) { echo "No matching backups. Create one first.\n"; return null; }
    printf("%4s  %-10s %10s  %s\n", '#', 'Format', 'KiB', 'Backup (UTC names)');
    foreach ($rows as $i=>$r)
        printf("%4d  %-10s %10d  %s\n", $i+1, $r['encrypted']?'Encrypted':'Plaintext',
            (int)ceil($r['size']/1024), $r['label']);
    $n = f30r_input('Select backup (0 = back): ');
    if ($n === '' || $n === '0') return null;
    if (!preg_match('/^[1-9][0-9]{0,7}$/D',$n) || !isset($rows[(int)$n-1])) f30r_error('Invalid backup number.');
    $entry = $rows[(int)$n-1];
    if (isset($entry['metadata'])) {
        $meta = json_decode(f30r_small($entry['metadata']),true);
        $entry['expected'] = $meta['sha256'] ?? '';
    } elseif (isset($entry['sidecar'])) {
        $entry['expected'] = substr(f30r_small($entry['sidecar']),0,64);
    }
    if (array_key_exists('expected',$entry) && !preg_match('/^[a-f0-9]{64}$/D',(string)$entry['expected']))
        f30r_error('Missing or invalid original backup checksum.');
    return $entry;
}

function f30r_preview($result, $live) {
    $target = $result['info'];
    $current = $live['info'];
    $changed = [];
    foreach (array_unique(array_merge(array_keys($target['sections']),array_keys($current['sections']))) as $tag)
        if (($target['sections'][$tag] ?? '') !== ($current['sections'][$tag] ?? '')) $changed[] = $tag;
    printf("%-22s %9s %9s\n", 'Configuration', 'Current', 'Backup');
    foreach (['users'=>'Local accounts','interfaces'=>'Interfaces','rules'=>'Legacy filter rules'] as $k=>$name)
        printf("%-22s %9d %9d\n", $name, $k==='interfaces'?count($current[$k]):$current[$k],
            $k==='interfaces'?count($target[$k]):$target[$k]);
    echo 'Selected sections with differences: ', implode(', ', $changed) ?: 'none', "\n";
    if ($target['interfaces'] !== $current['interfaces']) echo "Interface assignments differ. Use native remapping.\n";
    if ($target['ha'] || $current['ha']) echo "HA detected. Use a coordinated recovery plan.\n";
}

function f30r_guard($result, $live) {
    $a = $result['info'];
    $b = $live['info'];
    if (!$a || !$b) f30r_error('Only full XML configurations can be restored.');
    if (!$a['admin']) f30r_error('No enabled local administrator with configured authentication was found.');
    if ($a['ha'] || $b['ha']) f30r_error('HA recovery requires a coordinated restore.');
    if ($a['interfaces'] !== $b['interfaces']) f30r_error('Interface assignments differ. Use native recovery.');
    if ($a['version'] !== $b['version']) f30r_error('Configuration versions differ. Use native migration.');
    if (hash_equals($live['sha256'], $result['sha256'])) f30r_error('Already matches the saved configuration.');
}

function f30r_assert_hash($path, $expected) {
    if (@hash_file('sha256', $path) !== $expected)
        f30r_error('Configuration or safety copy changed. Inspect the console and verify the saved configuration before rebooting.');
}

function f30r_apply($base, $result, $live, $label) {
    f30r_guard($result, $live);
    if (hash('sha256', $result['data']) !== $result['sha256']) f30r_error('Invalid recovery payload.');
    $lock = f30r_lock($base);
    try {
        f30r_assert_hash('/conf/config.xml', $live['sha256']);
        f30r_install($base, $result, $live['sha256'], $label);
        f30r_assert_hash('/conf/config.xml', $result['sha256']);
        f30r_log('configuration-restored', $label);
    } finally { fclose($lock); }
    echo "Saved configuration verified. No reboot or service reload requested.\n";
    echo "Avoid further edits. Reboot from the console when ready, then test a new login and routed traffic.\n";
}

function f30r_menu($base) {
    $dir = f30r_dir($base.'/recovery', true);
    echo "\nBackup encryption and recovery\n";
    echo "  1) Create encrypted copy of current saved configuration\n";
    echo "  2) Encrypt an existing backup (keeps original)\n";
    echo "  3) Verify and preview a backup\n";
    echo "  4) Decrypt to a private file only\n";
    echo "  5) Restore full saved configuration (console required)\n";
    echo "  0) Back\n";
    echo "Private files: ",$dir,"\n";
    $action = f30r_input('Select: ');
    if ($action === '0' || $action === '') return;
    if (!in_array($action,['1','2','3','4','5'],true)) f30r_error('Invalid recovery option.');
    $entry = $action === '1' ? f30r_live() + ['label'=>'current config.xml'] : f30r_select($base,$action);
    if (!$entry) return;
    $encrypt = $action === '1' || $action === '2';
    $pass = $dest = null;
    if ($encrypt || $entry['encrypted']) {
        if ($encrypt) echo "Use a unique passphrase of 12 to 512 bytes. Keep it offline. Lost passphrases cannot be recovered.\n";
        $pass = f30r_input('Backup passphrase (hidden, blank cancels): ', true);
        if ($pass === '') return;
        if ($encrypt && !hash_equals($pass, f30r_input('Repeat passphrase (hidden): ', true)))
            f30r_error('Passphrases do not match.');
    }
    if ($entry['type'] === 'tgz' && ($encrypt || $action === '4')) {
        $space = @disk_free_space($dir);
        if ($space === false || $space < $entry['size'] * 1.01 + 16 * 1024 * 1024)
            f30r_error('Insufficient free space for a private archive copy and reserve.');
    }
    if ($action === '4' && f30r_input('Leave a root-only plaintext copy on disk? Type DECRYPT: ') !== 'DECRYPT') return;
    if ($encrypt || $action === '4') $dest = $dir.'/'.f30r_id().'.'.$entry['type'].($encrypt?'.f30':'');
    $result = f30r_transfer($entry, $dest, $pass, $encrypt);
    unset($pass);
    if ($dest) {
        echo $encrypt ? 'Encrypted copy: ' : 'Private plaintext copy: ', $dest, "\n";
        echo "Original files remain unchanged.\n";
        f30r_log($encrypt?'backup-encrypted':'backup-decrypted', basename($dest));
        if ($action === '4' && $entry['type']==='tgz') {
            f30r_save_checksum($dest,$result['sha256']);
            echo "Select this archive in menu 19 for individual file recovery.\n";
        } elseif ($action === '4' && $entry['type']==='json')
            echo "Select this snapshot in menu 27 for firewall recovery.\n";
        return;
    }
    echo $entry['encrypted'] ? "Authenticated encrypted backup.\n" : "Plaintext has no cryptographic proof of origin. Use only trusted backups.\n";
    echo 'Backup: ', $entry['label'], ' (', $result['bytes'], " bytes)\nSHA-256: ", $result['sha256'], "\n";
    if ($entry['type'] !== 'xml') { echo "File integrity only. Contents were not applied or extracted.\n"; return; }
    try { $live = f30r_transfer(f30r_live(),null); }
    catch (\RuntimeException $e) {
        if ($action === '5') throw $e;
        echo "Backup parsed. Cannot compare against the current configuration.\n";
        return;
    }
    f30r_preview($result, $live);
    if ($action !== '5') return;
    f30r_guard($result, $live);
    echo "Full restore can change addresses, users, keys, passwords, startup commands and firewall rules.\n";
    echo "Only restore a trusted same-release backup. Keep the recovery console open and stop other edits.\n";
    echo "A private plaintext safety backup will be made first. No automatic reboot.\n";
    $token = 'RESTORE '.substr($result['sha256'],0,8);
    if (f30r_input('With console access ready, type '.$token.' to replace the saved configuration: ') !== $token) {
        echo "Restore cancelled.\n"; return;
    }
    // The caller initializes native configuration libraries only for a confirmed restore.
    return [$base, $result, $live, $entry['label']];
}
