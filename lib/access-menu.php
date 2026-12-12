<?php
namespace PFStart;

function access_selection($text, $rows) {
    $text = trim($text);
    if ($text === '' || $text === '0') { return []; }
    if (strlen($text) > 4096 || !preg_match('/^[1-9][0-9]*(?:[\s,]+[1-9][0-9]*)*$/D', $text)) {
        fail('Enter row numbers separated by spaces or commas, or 0 to cancel.');
    }
    $found = array_column($rows, null, 'number'); $selected = [];
    foreach (preg_split('/[\s,]+/', $text) as $value) {
        if (!isset($found[$value])) { fail('A row number is absent from this list. Select again.'); }
        $selected[$value] = $found[$value];
    }
    return array_values($selected);
}

function access_menu_read($prompt) {
    echo $prompt;
    $line = fgets(STDIN, 4098);
    if ($line === false) { return null; }
    if (strlen($line) > 4096 && substr($line, -1) !== "\n") {
        while (($tail = fgets(STDIN, 4098)) !== false && substr($tail, -1) !== "\n") {}
        fail('Selection input is too long.');
    }
    return trim($line);
}

function access_menu_command($arguments) {
    // The interactive parent holds no operation lock. Each child obtains the
    // normal launcher lock only while checking/applying the exact selection.
    [$status] = run_command(array_merge(['/bin/sh', __DIR__ . '/../pf-start.sh'], $arguments), true);
    if ($status !== 0) { echo "The command refused or failed. Review its output and refresh the list.\n"; }
    return $status;
}

function access_menu($arguments) {
    $options = options_for($arguments, ['--kind' => true]);
    $kind = single_option($options, '--kind');
    if (!in_array($kind, ['users', 'keys'], true)) { fail('Use access-menu --kind users or --kind keys.'); }
    if (!stream_isatty(STDIN) || !stream_isatty(STDOUT)) { fail('Access selection requires an interactive terminal.'); }
    while (true) {
        echo "\n", $kind === 'users' ? 'Local user access' : 'SSH key access', "\n",
            "  1) Select entries to disable\n  2) Select entries to re-enable\n  3) List entries\n  0) Back\n";
        $choice = access_menu_read('Select: ');
        if ($choice === null || $choice === '0') { return; }
        if (!in_array($choice, ['1', '2', '3'], true)) { echo "Choose a number from the list.\n"; continue; }
        try {
            $baseline = access_refresh();
            $rows = $kind === 'users' ? access_users_inventory() : ssh_keys_inventory();
            if ($rows) { \FirewallCli\records($rows, false); } else { echo "(none)\n"; }
            if ($choice === '3') { continue; }
            $disable = $choice === '1';
            $text = access_menu_read('Row numbers separated by spaces or commas (0 = cancel): ');
            if ($text === null) { return; }
            $selected = access_selection($text, $rows);
            if (!$selected) { continue; }
            $args = [$kind . ($disable ? '-disable' : '-enable'), '--expect-config', $baseline];
            foreach ($selected as $row) {
                if ($kind === 'users') {
                    if (!$row[$disable ? 'can_disable' : 'can_enable']) {
                        fail('Account is protected or already in that state: ' . $row['user'] . '. ' . $row['protection']);
                    }
                    $args[] = '--user'; $args[] = $row['user'];
                } else {
                    if (!$row['selectable'] || $row['disabled'] === $disable) { fail('Selected key is unrecognized or already in that state.'); }
                    $args[] = '--key'; $args[] = $row['key_id'];
                }
            }
            if (access_menu_command($args) !== 0) { continue; }
            $answer = access_menu_read($disable ? 'Recovery console available; apply this preview? [y/N]: ' : 'Apply this preview? [y/N]: ');
            if ($answer === null) { return; }
            if (!in_array(strtolower($answer), ['y', 'yes'], true)) { echo "No change applied.\n"; continue; }
            if ($disable) { $args[] = '--console-ready'; }
            $args[] = '--apply';
            access_menu_command($args);
        } catch (\Throwable $error) {
            echo 'Selection refused: ', \FirewallCli\clean($error->getMessage()), "\n";
        }
    }
}
