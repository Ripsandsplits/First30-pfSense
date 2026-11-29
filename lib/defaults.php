<?php
namespace PFStart;

/* A competition password lives only in this process; never in kit state. */
function clear_competition_default() {
    unset($GLOBALS['PFSTART_COMPETITION_DEFAULT']);
}

function competition_default_is_set() {
    return isset($GLOBALS['PFSTART_COMPETITION_DEFAULT']) &&
        is_string($GLOBALS['PFSTART_COMPETITION_DEFAULT']) &&
        $GLOBALS['PFSTART_COMPETITION_DEFAULT'] !== '';
}

function read_competition_default($stream) {
    clear_competition_default();
    if (!is_resource($stream)) {
        fail('Cannot read the competition default password. Enter it again in the menu.');
    }
    // The menu sends one newline-terminated value on a private pipe. Bound the
    // read and reject malformed input without including any of it in errors.
    $data = stream_get_contents($stream, 4098);
    if ($data === false || strlen($data) < 2 || strlen($data) > 4097 || substr($data, -1) !== "\n") {
        fail('Competition password input is missing, too long, or incomplete. Enter it again in the menu.');
    }
    $password = substr($data, 0, -1);
    if (strpbrk($password, "\0\r\n") !== false) {
        fail('The competition password must be a single line without control delimiters.');
    }
    $GLOBALS['PFSTART_COMPETITION_DEFAULT'] = $password;
}

function load_competition_default() {
    clear_competition_default();
    $descriptor = getenv('PF_START_DEFAULT_PASSWORD_FD');
    if ($descriptor === false || $descriptor === '') { return; }
    // Only a descriptor number enters the environment, never the password.
    if ($descriptor !== '3') {
        fail('Unsupported competition password input. Enter it again in the menu.');
    }
    $stream = @fopen('php://fd/3', 'rb');
    if ($stream === false) {
        fail('Competition password input is unavailable. Enter it again in the menu.');
    }
    try {
        read_competition_default($stream);
    } finally {
        fclose($stream);
        putenv('PF_START_DEFAULT_PASSWORD_FD');
    }
}
