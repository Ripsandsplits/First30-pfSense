<?php
namespace PFStart;
use Throwable;

/* Persistent local account/key changes go through pfSense's account handler. */
const DISABLED_KEY_PREFIX = '# pf-start-disabled-key-v1:';

function access_config_hash() {
    $hash = hash_file('sha256', '/conf/config.xml');
    if ($hash === false) { fail('Cannot fingerprint the saved configuration.'); }
    return $hash;
}

function access_refresh() {
    $before = access_config_hash();
    native_call('access configuration refresh', function () { refresh_config(); });
    if (!hash_equals($before, access_config_hash())) {
        fail('Configuration changed while reading the access list. Refresh and select again.');
    }
    return $before;
}

function managed_access_users() {
    $result = []; $uids = [];
    foreach (config_get_path('system/user', []) as $index => $user) {
        $name = username_ok((string)($user['name'] ?? ''));
        $uid = (string)($user['uid'] ?? '');
        if (in_array($name, ['.', '..'], true) || strlen($name) > 32 || !ctype_digit($uid) || isset($result[$name]) || isset($uids[$uid])) {
            fail('Duplicate or invalid configured account identity. Review User Manager.');
        }
        $result[$name] = ['index' => $index, 'entry' => $user];
        $uids[$uid] = true;
    }
    if (count(array_filter($result, function ($u) { return (string)$u['entry']['uid'] === '0'; })) !== 1) {
        fail('Expected one configured UID-0 recovery administrator.');
    }
    return $result;
}

function access_operator_names() {
    $names = []; $uids = []; $identified = false;
    if (function_exists('posix_getlogin')) {
        $login = posix_getlogin();
        if (is_string($login) && $login !== '') { $names[] = $login; $identified = true; }
    }
    $snapshot = terminal_snapshot();
    $tty = $snapshot['current_tty'];
    foreach (explode("\n", $snapshot['who']) as $line) {
        $fields = preg_split('/\s+/', trim($line));
        if (count($fields) >= 2 && ($fields[1] === $tty || 'tty' . $fields[1] === $tty)) {
            $names[] = $fields[0]; $identified = true;
        }
    }
    $processes = [];
    foreach (explode("\n", $snapshot['processes']) as $line) {
        $f = preg_split('/\s+/', trim($line), 5);
        if (count($f) === 5 && ctype_digit($f[0]) && ctype_digit($f[1]) && ctype_digit($f[2])) {
            $processes[(int)$f[0]] = ['parent' => (int)$f[1], 'uid' => (string)$f[2]];
        }
    }
    $pid = getmypid(); $seen = [];
    while ($pid > 1 && isset($processes[$pid]) && !isset($seen[$pid])) {
        $seen[$pid] = true;
        $uids[] = $processes[$pid]['uid'];
        $pid = $processes[$pid]['parent'];
    }
    // Ancestors retain the original user's UID when sudo/su starts a root shell.
    foreach (managed_access_users() as $name => $item) {
        if (in_array((string)$item['entry']['uid'], $uids, true)) { $names[] = $name; }
    }
    return ['names' => array_values(array_unique($names)), 'identified' => $identified];
}

function access_users_inventory() {
    $operator = access_operator_names(); $rows = []; $number = 0;
    $managed = managed_access_users();
    foreach (account_inventory() as $account) {
        $protected = [];
        if ($account['kind'] !== 'managed') { $protected[] = 'OS-only; use native account tools'; }
        if ((string)$account['uid'] === '0') { $protected[] = 'UID-0 recovery account'; }
        if (($managed[$account['name']]['entry']['scope'] ?? '') === 'system') { $protected[] = 'built-in system account'; }
        if (in_array($account['name'], $operator['names'], true)) { $protected[] = 'current operator'; }
        $rows[] = ['number' => ++$number, 'user' => $account['name'], 'uid' => $account['uid'],
            'kind' => $account['kind'], 'disabled' => $account['disabled'],
            'expired' => $account['expired'], 'privileged' => $account['privileged'],
            'can_disable' => !$protected && !$account['disabled'],
            'can_enable' => $account['kind'] === 'managed' && $account['disabled'],
            'protection' => implode('; ', $protected)];
    }
    return $rows;
}

function authorized_lines($user) {
    $encoded = $user['authorizedkeys'] ?? '';
    $text = base64_decode($encoded, true);
    if ($text === false || strpos($text, "\0") !== false || strlen($text) > 1024 * 1024) {
        fail('Invalid or oversized authorized-keys field for ' . $user['name'] . '. Review User Manager.');
    }
    return $text === '' ? [] : preg_split('/\r\n|\r|\n/', $text);
}

function ssh_key_type($type) {
    return (bool)preg_match('/^(?:(?:ssh-(?:rsa|dss|ed25519)|ecdsa-sha2-nistp(?:256|384|521))(?:-cert-v01@openssh\.com)?|sk-(?:ssh-ed25519|ecdsa-sha2-nistp256)(?:@openssh\.com|-cert-v01@openssh\.com))$/D', $type);
}

function ssh_key_metadata($line) {
    // Read at most the first three shell-like fields. Options can contain quoted
    // spaces or apparent key types; never execute options or print their values.
    $tokens = []; $length = strlen($line); $i = 0;
    while ($i < $length && count($tokens) < 3) {
        while ($i < $length && ($line[$i] === ' ' || $line[$i] === "\t")) { $i++; }
        if ($i === $length) { break; }
        $start = $i; $quoted = false;
        for (; $i < $length; $i++) {
            $c = $line[$i];
            if ($c === '\\' && $i + 1 < $length) { $i++; continue; }
            if ($c === '"') { $quoted = !$quoted; }
            if (!$quoted && ($c === ' ' || $c === "\t")) { break; }
        }
        if ($quoted) { return null; }
        $tokens[] = ['text' => substr($line, $start, $i - $start), 'end' => $i];
        if (count($tokens) === 2 && ssh_key_type($tokens[0]['text'])) { break; }
    }
    foreach ([0, 1] as $position) {
        $type = $tokens[$position]['text'] ?? '';
        if (!ssh_key_type($type)) { continue; }
        $encoded = $tokens[$position + 1]['text'] ?? '';
        $blob = base64_decode($encoded, true);
        if ($blob === false || strlen($blob) < 5) { return null; }
        $size = unpack('Nsize', substr($blob, 0, 4))['size'];
        if ($size < 1 || $size > 255 || strlen($blob) < 4 + $size || substr($blob, 4, $size) !== $type) { return null; }
        return ['type' => $type, 'fingerprint' => 'SHA256:' . rtrim(base64_encode(hash('sha256', $blob, true)), '='),
            'comment' => trim(substr($line, $tokens[$position + 1]['end'])), 'options_present' => $position === 1];
    }
    return null;
}

function ssh_keys_inventory($requested = []) {
    $users = managed_access_users(); $rows = []; $number = 0;
    foreach ($requested as $name) { if (!isset($users[username_ok($name)])) { fail('No configured user named ' . $name); } }
    foreach ($users as $name => $item) {
        if ($requested && !in_array($name, $requested, true)) { continue; }
        foreach (authorized_lines($item['entry']) as $lineNumber => $stored) {
            $line = trim($stored); $disabled = false;
            if (strpos($line, DISABLED_KEY_PREFIX) === 0) {
                $line = base64_decode(substr($line, strlen(DISABLED_KEY_PREFIX)), true);
                if ($line === false || preg_match('/[\r\n\0]/', $line)) { fail('Invalid saved disabled-key marker for ' . $name); }
                $disabled = true;
            } elseif ($line === '' || $line[0] === '#') { continue; }
            $metadata = ssh_key_metadata($line);
            $rows[] = ['number' => ++$number, 'user' => $name, 'uid' => $item['entry']['uid'],
                'key_id' => hash('sha256', json_encode([$name, (string)$item['entry']['uid'], $lineNumber, $stored])),
                'line_number' => $lineNumber + 1, 'disabled' => $disabled,
                'type' => $metadata['type'] ?? 'unrecognized', 'fingerprint' => $metadata['fingerprint'] ?? '',
                'comment' => $metadata['comment'] ?? '', 'options_present' => $metadata['options_present'] ?? false,
                'selectable' => $metadata !== null,
                'review' => $metadata ? '' : 'Unrecognized key line; review in User Manager'];
        }
    }
    foreach ($rows as &$row) {
        $row['other_active_copies'] = $row['fingerprint'] === '' ? 0 : count(array_filter($rows, function ($r) use ($row) {
            return !$r['disabled'] && $r['key_id'] !== $row['key_id'] && $r['fingerprint'] === $row['fingerprint'];
        }));
    }
    unset($row);
    return $rows;
}

function access_native_state($user) {
    $privileges = (array)($user['priv'] ?? []);
    $memberships = configured_user_groups($user, config_get_path('system/group', []));
    foreach (config_get_path('system/group', []) as $group) {
        if (in_array($group['name'] ?? '', $memberships, true)) {
            $privileges = array_merge($privileges, (array)($group['priv'] ?? []));
        }
    }
    if ((string)$user['uid'] === '0') { return ['locked' => false, 'shell' => '/etc/rc.initial']; }
    $shell = '/sbin/nologin'; $locked = true;
    foreach ([['page-all', '/bin/tcsh'], ['user-shell-access', '/bin/tcsh'],
              ['user-copy-files-chroot', '/usr/local/sbin/scponlyc'], ['user-copy-files', '/usr/local/bin/scponly'],
              ['user-ssh-tunnel', '/usr/local/sbin/ssh_tunnel_shell'], ['user-ipsec-xauth-dialin', '/sbin/nologin']] as $entry) {
        if (in_array($entry[0], $privileges, true)) { $shell = $entry[1]; $locked = false; break; }
    }
    if (isset($user['disabled']) || (!empty($user['expires']) && strtotime($user['expires']) < time())) {
        $shell = '/sbin/nologin'; $locked = true;
    }
    return ['locked' => $locked, 'shell' => $shell];
}

function access_normalize_users($users) {
    foreach ($users as &$user) { if (isset($user['disabled'])) { $user['disabled'] = true; } }
    unset($user);
    return $users;
}

function access_preflight($selected) {
    foreach (['config_set_path', 'write_config', 'index_users', 'local_user_set'] as $function) {
        if (!function_exists($function)) { fail('Missing native account API ' . $function); }
    }
    if (config_get_path('hasync/adminsync') === 'on' || config_get_path('hasync/synchronizetoip')) {
        fail('Coordinate HA peers before changing local account or key access.');
    }
    $auth = auth_get_authserver(config_get_path('system/webgui/authmode'));
    if (!empty($auth['type']) && $auth['type'] !== 'Local Auth') {
        fail('Remote GUI authentication requires a deployment-specific access procedure.');
    }
    $os = system_users();
    foreach ($selected as $name => $user) {
        $hash = password_hash_for_user($user);
        if ($hash === '' || !isset($os[$name]) || (string)$user['uid'] !== $os[$name][2] ||
            !hash_equals(preg_replace('/^\*LOCKED\*/', '', $hash), preg_replace('/^\*LOCKED\*/', '', $os[$name][1]))) {
            fail('Configured/OS identity or password mismatch for ' . $name . '; use User Manager to reconcile it first.');
        }
        if ((string)$user['uid'] === '0' && !hash_equals($hash, $os['root'][1] ?? '')) { fail('Root password synchronization mismatch.'); }
        $home = (string)$user['uid'] === '0' ? '/root' : '/home/' . $name;
        if ($os[$name][8] !== $home) { fail('Unexpected home directory for ' . $name); }
        foreach ([$home, $home . '/.ssh', $home . '/.ssh/authorized_keys'] as $path) {
            if (is_link($path)) { fail('Refusing a symlink in the account key path for ' . $name); }
        }
        $path = $home . '/.ssh/authorized_keys';
        if (file_exists($path) && (!is_file($path) || stat($path)['nlink'] !== 1)) { fail('Unexpected or hard-linked authorized_keys object for ' . $name); }
        $expected = base64_decode($user['authorizedkeys'] ?? '', true);
        if ($expected === false || (file_exists($path) ? file_get_contents($path) : '') !== $expected) {
            fail('Runtime SSH keys differ from User Manager for ' . $name . '; inspect them before synchronizing.');
        }
    }
    return $os;
}

function access_change($kind, $disable, $options) {
    $baseline = access_refresh();
    $expectedHash = single_option($options, '--expect-config');
    if ($expectedHash !== null && (!preg_match('/^[a-f0-9]{64}$/D', $expectedHash) || !hash_equals($expectedHash, $baseline))) {
        fail('The access list changed after selection. Refresh the list and select again.');
    }
    $users = managed_access_users(); $beforeUsers = config_get_path('system/user', []);
    $afterUsers = $beforeUsers; $selected = []; $preview = [];
    if ($kind === 'users') {
        $names = array_values(array_unique($options['--user'] ?? []));
        if (!$names) { fail('Select at least one --user NAME.'); }
        $inventory = array_column(access_users_inventory(), null, 'user');
        foreach ($names as $name) {
            if (!isset($users[username_ok($name)], $inventory[$name])) { fail('No managed user named ' . $name); }
            $row = $inventory[$name];
            if (!$row[$disable ? 'can_disable' : 'can_enable']) {
                fail('Account is protected or already in the requested state: ' . $name . '. ' . $row['protection']);
            }
            $user = $users[$name]['entry']; $selected[$name] = $user;
            if ($disable) { $user['disabled'] = true; } else { unset($user['disabled']); }
            $afterUsers[$users[$name]['index']] = $user;
            $preview[] = ['user' => $name, 'action' => $disable ? 'Disable account' : 'Enable account', 'uid' => $user['uid']];
        }
        $admins = array_filter($afterUsers, function ($user) {
            $groups = configured_user_groups($user, config_get_path('system/group', []));
            $priv = (array)($user['priv'] ?? []);
            foreach (config_get_path('system/group', []) as $g) {
                if (in_array($g['name'] ?? '', $groups, true)) { $priv = array_merge($priv, (array)($g['priv'] ?? [])); }
            }
            return !isset($user['disabled']) && (empty($user['expires']) || strtotime($user['expires']) >= time()) &&
                ((string)$user['uid'] === '0' || in_array('page-all', $priv, true) || in_array('admins', $groups, true));
        });
        if ($disable && !$admins) { fail('Refusing to disable the last enabled local administrator.'); }
    } else {
        $keys = array_values(array_unique($options['--key'] ?? []));
        if (!$keys) { fail('Select at least one --key KEY_ID from keys.'); }
        $inventory = array_column(ssh_keys_inventory(), null, 'key_id'); $lines = [];
        foreach ($keys as $key) {
            if (!isset($inventory[$key])) { fail('Key is absent or changed. Refresh the SSH key list.'); }
            $row = $inventory[$key];
            if (!$row['selectable'] || $row['disabled'] === $disable) { fail('Key is unrecognized or already in the requested state.'); }
            $name = $row['user']; $selected[$name] = $users[$name]['entry'];
            if (!isset($lines[$name])) { $lines[$name] = authorized_lines($selected[$name]); }
            $index = $row['line_number'] - 1;
            $lines[$name][$index] = $disable ? DISABLED_KEY_PREFIX . base64_encode($lines[$name][$index]) :
                base64_decode(substr(trim($lines[$name][$index]), strlen(DISABLED_KEY_PREFIX)), true);
            $preview[] = ['user' => $name, 'fingerprint' => $row['fingerprint'], 'comment' => $row['comment'],
                'key_id' => $key, 'action' => $disable ? 'Disable key entry' : 'Enable key entry',
                'other_active_copies' => $row['other_active_copies']];
        }
        foreach ($lines as $name => $value) {
            $text = implode("\n", $value);
            if (strlen($text) > 1024 * 1024) { fail('The modified key field exceeds the supported size.'); }
            $afterUsers[$users[$name]['index']]['authorizedkeys'] = base64_encode($text);
        }
        if ($disable) {
            foreach ($preview as &$row) {
                $row['remaining_active_copies'] = count(array_filter($inventory, function ($r) use ($row, $keys) {
                    return !$r['disabled'] && $r['fingerprint'] === $row['fingerprint'] && !in_array($r['key_id'], $keys, true);
                }));
                unset($row['other_active_copies']);
            }
            unset($row);
        }
    }
    output_json(['preview' => empty($options['--apply']), 'access_changes' => $preview,
        'config_sha256' => $baseline, 'existing_sessions' => 'Remain active; revoke them separately if required',
        'scope' => 'Configured local users and User Manager SSH key entries; external keys and remote identities need separate review']);
    if (empty($options['--apply'])) { return; }
    require_no_management_trial();
    if ($disable && empty($options['--console-ready'])) { fail('Disabling access requires --console-ready after checking recovery-console access.'); }
    $osBefore = access_preflight($selected);
    $backup = configuration_backup('before selected local ' . $kind . ' access change');
    if (!hash_equals($baseline, access_config_hash())) { fail('Configuration changed before apply. Select again.'); }
    record_action('access-change-started', ['kind' => $kind, 'disable' => $disable, 'selection' => $preview, 'backup' => $backup]);
    try {
        config_set_path('system/user', $afterUsers);
        $result = native_call('save local access change', function () { return write_config('pf-start selected local access change'); });
        if ($result === false || (is_int($result) && $result < 0)) { fail('Native configuration save failed.'); }
        native_call('verify saved access configuration', function () { refresh_config(); });
        if (access_normalize_users(config_get_path('system/user', [])) !== access_normalize_users($afterUsers)) { fail('Saved user configuration differs from the reviewed change.'); }
        $savedHash = access_config_hash();
        $GLOBALS['userindex'] = index_users();
        foreach ($selected as $name => $unused) {
            if (!hash_equals($savedHash, access_config_hash())) { fail('Configuration changed during native account synchronization.'); }
            $user = $afterUsers[$users[$name]['index']];
            native_call('synchronize local account access', function () use ($user) { local_user_set($user); });
            $os = system_users(); $current = $os[$name] ?? null;
            if (!$current || $current[2] !== (string)$user['uid'] ||
                !hash_equals(preg_replace('/^\*LOCKED\*/', '', password_hash_for_user($user)), preg_replace('/^\*LOCKED\*/', '', $current[1]))) {
                fail('Native account identity/hash synchronization was not verified for ' . $name);
            }
            $expectedState = access_native_state($user);
            if ((strpos($current[1], '*LOCKED*') === 0) !== $expectedState['locked'] || $current[9] !== $expectedState['shell']) {
                fail('Native account lock/shell state was not verified for ' . $name);
            }
            if ($kind === 'keys' && array_slice($osBefore[$name], 1) !== array_slice($current, 1)) {
                fail('Unrelated OS account state changed while updating keys for ' . $name);
            }
            $home = (string)$user['uid'] === '0' ? '/root' : '/home/' . $name;
            $expected = base64_decode($user['authorizedkeys'] ?? '', true);
            $path = $home . '/.ssh/authorized_keys';
            if ((is_file($path) ? file_get_contents($path) : '') !== $expected || is_link($path)) {
                fail('Runtime authorized_keys synchronization was not verified for ' . $name);
            }
            if ((string)$user['uid'] === '0' && ($os['root'][1] ?? '') !== $osBefore['root'][1]) { fail('Unexpected root password change during key synchronization.'); }
        }
        if (!hash_equals($savedHash, access_config_hash())) { fail('Configuration changed before final access verification.'); }
        record_action('access-change-verified', ['kind' => $kind, 'disable' => $disable, 'selection' => $preview, 'backup' => $backup]);
        echo "Saved configuration and native account/key files verified. Existing sessions remain active.\n";
    } catch (Throwable $error) {
        record_action('access-change-needs-review', ['backup' => $backup, 'error' => $error->getMessage()]);
        fail('Access change needs review; saved/OS state may already have changed. Backup: ' . $backup . '. ' . $error->getMessage());
    }
}
