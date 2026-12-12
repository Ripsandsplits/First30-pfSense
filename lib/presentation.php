<?php
namespace FirewallCli;

/* Console formatting only. Saved state and report encodings are unchanged. */
function json_mode() { return ($GLOBALS['FIREWALL_CLI_FORMAT'] ?? 'table') === 'json'; }

function output_arguments($arguments) {
    $result = []; $seen = false;
    foreach ($arguments as $argument) {
        if ($argument === '--json') {
            if ($seen) { throw new \RuntimeException('Specify --json once.'); }
            $seen = true;
        } else { $result[] = $argument; }
    }
    $GLOBALS['FIREWALL_CLI_FORMAT'] = $seen ? 'json' : 'table';
    return $result;
}

function columns() {
    $value = getenv('COLUMNS');
    return is_string($value) && ctype_digit($value) && (int)$value >= 40 && (int)$value <= 200
        ? (int)$value - 2 : 78;
}

function clean($text) {
    $text = str_replace(["\r\n", "\r", "\t"], ["\n", "\n", '    '], (string)$text);
    $text = preg_replace('/[\x00-\x08\x0B\x0C\x0E-\x1F\x7F]/', '', $text);
    if (!preg_match('//u', $text)) {
        $text = preg_replace_callback('/[\x80-\xFF]/', function ($m) { return sprintf('\\x%02X', ord($m[0])); }, $text);
    }
    return $text;
}

function width($text) {
    if (function_exists('mb_strwidth')) { return mb_strwidth($text, 'UTF-8'); }
    return preg_match_all('/./us', $text) - preg_match_all('/\p{M}/u', $text)
        + preg_match_all('/[\p{Han}\p{Hiragana}\p{Katakana}\p{Hangul}]/u', $text);
}

function wrap($text, $limit) {
    $result = [];
    foreach (explode("\n", clean($text)) as $paragraph) {
        $line = []; $used = 0; $space = null;
        preg_match_all('/.{1,256}/us', $paragraph, $chunks);
        foreach ($chunks[0] as $chunk) {
            foreach (preg_split('//u', $chunk, -1, PREG_SPLIT_NO_EMPTY) as $char) {
                $size = width($char);
                if ($used + $size > $limit && $line) {
                    if ($space !== null && $space > 0) {
                        $result[] = implode('', array_slice($line, 0, $space));
                        $line = array_slice($line, $space + 1);
                    } else { $result[] = implode('', $line); $line = []; }
                    $used = width(implode('', $line)); $space = null;
                    foreach ($line as $index => $item) { if ($item === ' ') { $space = $index; } }
                }
                $line[] = $char; $used += $size;
                if ($char === ' ') { $space = count($line) - 1; }
            }
        }
        $result[] = implode('', $line);
    }
    return $result ?: [''];
}

function label($key) {
    $aliases = ['competition_default_supplied' => 'Provided default supplied',
        'known_default' => 'Default match', 'authorized_key_line_sha256' => 'SSH key digests',
        'current_tty' => 'Operator terminal', 'reasons' => 'Why selected', 'size_bytes' => 'Size (bytes)'];
    if (isset($aliases[$key])) { return $aliases[$key]; }
    $words = explode(' ', str_replace(['_', '-'], ' ', (string)$key));
    return implode(' ', array_map(function ($word) {
        return in_array(strtolower($word), ['ip','ipv4','ipv6','ssh','gui','uid','tcp','nat','utc','sha256'], true)
            ? strtoupper($word) : ucfirst($word);
    }, $words));
}

function value($item) {
    if (is_bool($item)) { return $item ? 'Yes' : 'No'; }
    if ($item === null) { return '(not set)'; }
    if (!is_array($item)) { return (string)$item === '' ? '-' : clean($item); }
    if (!$item) { return '(none)'; }
    $parts = [];
    foreach ($item as $key => $entry) { $parts[] = (is_int($key) ? '' : label($key) . ': ') . value($entry); }
    return implode("\n", $parts);
}

function heading($title) {
    echo "\n", implode("\n", wrap($title, columns())), "\n";
}

function table($headers, $rows, $minimum = []) {
    $count = count($headers); $available = columns() - 3 * ($count - 1);
    $sizes = []; $floors = [];
    foreach ($headers as $index => $header) {
        $floors[$index] = $minimum[$index] ?? min(6, max(3, width(clean($header))));
        $sizes[$index] = max($floors[$index], min(columns(), width(clean($header))));
        foreach ($rows as $row) {
            foreach (explode("\n", value($row[$index] ?? null)) as $line) { $sizes[$index] = max($sizes[$index], min(columns(), width($line))); }
        }
    }
    if (array_sum($floors) > $available && $count > 2) {
        foreach ($rows as $index => $row) {
            heading('Item ' . ($index + 1)); $fields = [];
            foreach ($headers as $column => $header) { $fields[] = [$header, $row[$column] ?? null]; }
            table(['Field','Value'], $fields);
        }
        return;
    }
    while (array_sum($sizes) > $available) {
        $largest = null;
        foreach ($sizes as $index => $size) {
            if ($size > $floors[$index] && ($largest === null || $size > $sizes[$largest])) { $largest = $index; }
        }
        if ($largest === null) { break; }
        $sizes[$largest]--;
    }
    $print = function ($row) use ($sizes, $count) {
        $cells = []; $height = 1;
        for ($i = 0; $i < $count; $i++) { $cells[$i] = wrap(value($row[$i] ?? null), $sizes[$i]); $height = max($height, count($cells[$i])); }
        for ($line = 0; $line < $height; $line++) {
            $parts = [];
            for ($i = 0; $i < $count; $i++) {
                $text = $cells[$i][$line] ?? '';
                $parts[] = $text . str_repeat(' ', max(0, $sizes[$i] - width($text)));
            }
            echo rtrim(implode(' | ', $parts)), "\n";
        }
    };
    $print($headers);
    echo implode('-+-', array_map(function ($size) { return str_repeat('-', $size); }, $sizes)), "\n";
    foreach ($rows as $row) { $print($row); }
    if (!$rows) { echo "(none)\n"; }
}

function records_have($rows, $fields) {
    foreach ($rows as $row) {
        if (!is_array($row)) { return false; }
        foreach ($fields as $field) { if (!array_key_exists($field, $row)) { return false; } }
    }
    return true;
}

function records($rows, $showKeyIds = true) {
    if (records_have($rows, ['number','user','key_id','fingerprint'])) {
        table(['#','User','Status','Key / fingerprint / comment','Review'], array_map(function ($r) {
            return [$r['number'], $r['user'], $r['disabled'] ? 'Disabled' : 'Active',
                $r['type'] . "\n" . $r['fingerprint'] . "\n" . $r['comment'],
                $r['review'] ?: (($r['options_present'] ? 'Options present. ' : '') .
                    ($r['other_active_copies'] ? 'Other active copies: ' . $r['other_active_copies'] : ''))];
        }, $rows), [1,6,6,12,6]);
        if ($showKeyIds) { foreach ($rows as $r) { echo 'Key ', $r['number'], ' ID: ', clean($r['key_id']), "\n"; } }
        return;
    }
    if (records_have($rows, ['number','user','can_disable','protection'])) {
        table(['#','User','UID','Status','Access / protection'], array_map(function ($r) {
            return [$r['number'], $r['user'], $r['uid'], $r['disabled'] ? 'Disabled' : ($r['expired'] ? 'Expired' : 'Enabled'),
                $r['protection'] ?: ($r['privileged'] ? 'Privileged account' : 'Local account')];
        }, $rows), [1,6,3,6,12]); return;
    }
    if (records_have($rows, ['key','name','running'])) {
        table(['Key','Service','Status','Description'], array_map(function ($r) {
            return [$r['key'], $r['name'], $r['running'] ? 'Running' : 'Stopped', $r['description'] ?? ''];
        }, $rows), [16,8,7,8]); return;
    }
    if (records_have($rows, ['target','reachable'])) {
        table(['Target','Result','Details'], array_map(function ($r) {
            return [$r['target'], $r['reachable'] ? 'PASS' : 'FAIL', $r['error'] ?? ''];
        }, $rows), [12,6,8]); return;
    }
    if (records_have($rows, ['key','path','size_bytes'])) {
        table(['Key','Modified (UTC)','Bytes','File'], array_map(function ($r) {
            return [$r['key'], $r['modified_utc'] ?? '', $r['size_bytes'], $r['path']];
        }, $rows), [20,20,5,8]); return;
    }
    if (records_have($rows, ['key','last_modified_utc','size_bytes'])) {
        table(['Key','Last seen (UTC)','Bytes'], array_map(function ($r) {
            return [$r['key'], $r['last_modified_utc'], $r['size_bytes']];
        }, $rows), [20,20,5]); return;
    }
    $keys = [];
    foreach ($rows as $row) { foreach (array_keys($row) as $key) { if (!in_array($key, $keys, true)) { $keys[] = $key; } } }
    if (!$keys) { echo "(empty records)\n"; return; }
    if (count($keys) > 6) {
        foreach ($rows as $index => $row) { render($row, 'Item ' . ($index + 1)); }
        return;
    }
    table(array_map(__NAMESPACE__ . '\\label', $keys), array_map(function ($row) use ($keys) {
        return array_map(function ($key) use ($row) { return $row[$key] ?? null; }, $keys);
    }, $rows));
}

function accounts($items) {
    $rows = [];
    foreach ($items as $account) {
        $state = [];
        foreach (['disabled','expired','locked'] as $flag) { if (!empty($account[$flag])) { $state[] = ucfirst($flag); } }
        $rows[] = [$account['name'], $account['uid'] ?? null, $account['kind'], implode(', ', $state) ?: 'Active',
            $account['privileged'], $account['known_default'], count($account['authorized_key_line_sha256'] ?? [])];
    }
    table(['Account','UID','Type','Status','Priv.','Default','Keys'], $rows, [8,3,4,6,4,7,4]);
    $shown = array_flip(['name','uid','kind','disabled','expired','locked','privileged','known_default']);
    foreach ($items as $account) {
        $details = array_diff_key($account, $shown);
        if ($details) { render($details, 'Account details: ' . $account['name']); }
    }
}

function render($data, $title = '') {
    if ($title !== '') { heading($title); }
    if (!is_array($data)) { table(['Value'], [[$data]]); return; }
    if (!$data) { echo "(none)\n"; return; }
    $first = reset($data);
    if (is_array($first) && records_have($data, ['name','kind','known_default','privileged'])) { accounts($data); return; }
    $list = array_keys($data) === range(0, count($data) - 1);
    if ($list) {
        $allRecords = true;
        foreach ($data as $entry) { if (!is_array($entry)) { $allRecords = false; break; } }
        if ($allRecords) { records($data); }
        else { table(['Value'], array_map(function ($entry) { return [$entry]; }, $data)); }
        return;
    }
    $fields = []; $nested = [];
    foreach ($data as $key => $entry) {
        $simpleList = is_array($entry) && (!$entry || array_keys($entry) === range(0, count($entry) - 1));
        if ($simpleList) { foreach ($entry as $part) { if (is_array($part)) { $simpleList = false; break; } } }
        if (!is_array($entry) || $simpleList) { $fields[] = [label($key), $entry]; }
        else { $nested[$key] = $entry; }
    }
    if ($fields) { table(['Setting','Value'], $fields, [10,12]); }
    foreach ($nested as $key => $entry) { render($entry, label($key)); }
}
