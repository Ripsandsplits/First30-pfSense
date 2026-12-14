"""Exercise the real POSIX shell menu with a recording backend, never a firewall."""
import json
import hashlib
import os
from pathlib import Path
import pty
import re
import select
import shlex
import signal
import subprocess
import tempfile
import termios
import time

repo = Path(__file__).resolve().parent.parent
checks = 0


def check(condition, label):
    global checks
    assert condition, label
    checks += 1


with tempfile.TemporaryDirectory(prefix="pf-start-menu-") as temporary:
    root = Path(temporary)
    trace = root / "calls.jsonl"
    locks = root / "locks.log"
    private_trace = root / "input-metadata.jsonl"
    environment = dict(os.environ, PF_TEST_TRACE=str(trace), PF_TEST_LOCK=str(locks), PF_TEST_SECRET_TRACE=str(private_trace))
    (root / "HELP.txt").write_text((repo / "HELP.txt").read_text())
    (root / "record.py").write_text('''import hashlib,json,os,sys
args=sys.argv[1:]
if '--' in args: args=args[args.index('--')+1:]
with open(os.environ['PF_TEST_TRACE'],'a') as f: f.write(json.dumps(args)+'\\n')
candidate=None
if os.environ.get('PF_START_DEFAULT_PASSWORD_FD')=='3':
 with os.fdopen(3,'rb') as pipe: data=pipe.read()
 assert data.endswith(b'\\n')
 candidate=data[:-1]
metadata={'command':args[0] if args else '', 'digest':hashlib.sha256(candidate).hexdigest() if candidate is not None else None,
 'stdin_is_tty':os.isatty(0),'exported_secret_vars':[k for k in ['menu_competition_password','menu_password_first','menu_secret_reply'] if k in os.environ],
 'environment_contains_secret':candidate is not None and any(candidate in v.encode() for v in os.environ.values()),
 'arguments_contain_secret':candidate is not None and any(candidate in a.encode() for a in args)}
with open(os.environ['PF_TEST_SECRET_TRACE'],'a') as f: f.write(json.dumps(metadata)+'\\n')
print('SIMULATED',json.dumps(args))
sys.exit(7 if args and args[0]==os.environ.get('PF_TEST_FAIL') else 0)
''')
    backend = 'exec python3 ' + shlex.quote(str(root / "record.py")) + ' "$@"\n'
    (root / "pf-start.sh").write_text('#!/bin/sh\n' + backend)
    seen_commands = set()

    def calls():
        return [json.loads(x) for x in trace.read_text().splitlines()] if trace.exists() else []

    def drive(text, fail=""):
        trace.unlink(missing_ok=True)
        result = subprocess.run(
            ["/bin/sh", "-c", 'set -eu; kit_dir=$1; . "$2"; menu_main',
             "menu-test", str(root), str(repo / "lib/menu.sh")],
            input=text, text=True, capture_output=True, timeout=8,
            env=dict(environment, PF_TEST_FAIL=fail))
        assert result.returncode == 0, result.stdout + result.stderr
        seen_commands.update(args[0] for args in calls() if args)
        return calls(), result.stdout

    actual, output = drive("0\n")
    check(not actual and "View saved logs and reports" in output, "menu exit runs no tool")
    actual, output = drive("1\n\n0\n")
    check(actual == [["audit"]], "opening audit routes without mutation flags")
    actual, output = drive("2\n\n\n0\n")
    check(actual == [["backup"]], "blank apply answer cancels")
    actual, output = drive("2\ny\n\n0\n")
    check(actual == [["backup"], ["backup", "--apply"]], "backup previews before apply")
    actual, output = drive("2\ny\n0\n", fail="backup")
    check(actual == [["backup"]] and "status 7" in output, "failed preview never applies and menu survives")
    actual, output = drive("3\nadmin ops\ny\ny\n\n0\n")
    rotate = ["rotate", "--user", "admin", "--user", "ops", "--defaults-only"]
    check(actual == [rotate, rotate + ["--apply"]], "password selection preserves usernames and defaults scope")
    actual, output = drive("3\n* $(touch " + str(root / "proof") + ")\nn\nn\n\n0\n")
    check("*" in actual[0] and "$(touch" in actual[0] and not (root / "proof").exists(), "typed text is never evaluated or expanded as a wildcard")
    actual, output = drive("4\n\n0\n")
    check(actual == [["sessions"]], "session listing routes correctly")
    actual, output = drive("5\npts/2\ny\n\n0\n")
    check(actual == [["sessions"], ["sessions-kill", "--tty", "pts/2"], ["sessions-kill", "--tty", "pts/2", "--apply"]], "terminal selection is explicit and previewed")
    actual, output = drive("5\nothers\nn\n\n0\n")
    check(actual[-1] == ["sessions-kill", "--others"], "other-terminal selection is available")
    actual, output = drive("6\nkey123\ny\n\n0\n")
    check(actual[-1] == ["gui-revoke", "--session", "key123", "--apply"], "GUI session keys reach the revocation handler")
    actual, output = drive("6\nall\nn\n\n0\n")
    check(actual[-1] == ["gui-revoke", "--all"], "all-GUI-session revocation can be previewed")
    actual, output = drive("7\n\n0\n")
    check(actual == [["services"]], "service inventory is selectable")
    actual, output = drive("8\ngui\ny\n\n0\n")
    check(actual[-1] == ["service-restart", "--service", "gui", "--apply"], "selected service restart retains preview/apply")
    actual, output = drive("9\n192.0.2.1:443 [2001:db8::1]:22\n\n0\n")
    check(actual == [["check", "--tcp", "192.0.2.1:443", "--tcp", "[2001:db8::1]:22"]], "TCP targets retain IPv6 brackets")
    actual, output = drive("10\n1\n0\n\n0\n")
    check(actual == [["management-status"]], "management submenu returns to the main menu")
    actual, output = drive("10\n2\nlan opt1\n192.0.2.10/32 2001:db8::/64\n443,22\n\ny\n0\n\n0\n")
    stage = ["management-stage", "--interface", "lan", "--interface", "opt1", "--allow", "192.0.2.10/32", "--allow", "2001:db8::/64", "--ports", "443,22", "--timeout", "180"]
    check(actual == [stage, stage + ["--console-ready", "--apply"]], "management staging collects sources, ports, timeout and console assertion")
    for number, command in [("3", "management-enforce"), ("4", "management-confirm"), ("5", "management-rollback")]:
        actual, output = drive("10\n" + number + "\ntoken123\ny\n0\n\n0\n")
        flags = ["--apply"] if number == "5" else ["--access-tested", "--apply"]
        check(actual == [["management-status"], [command, "--token", "token123"], [command, "--token", "token123"] + flags], command + " preserves its existing assertions")
    actual, output = drive("11\n\n12\n\n0\n")
    check(actual == [["logs"], ["help"]], "saved logs and help are available from the same menu")
    actual, output = drive("13\ny\n\n0\n")
    check(actual == [["reboot"]], "ordinary yes cannot trigger a reboot")
    actual, output = drive("13\nREBOOT\n\n0\n")
    check(actual[-1] == ["reboot", "--console-ready", "--apply"], "explicit reboot confirmation reaches the guarded handler")
    actual, output = drive("99\n\n0\n")
    check(not actual and "Choose a number" in output, "invalid selection does not run a command")
    actual, output = drive("")
    check(not actual, "EOF exits without a busy loop")
    actual, output = drive("17\n\n0\n")
    check(actual == [["recovery", "--apply"]] and "17) Encrypt" in output, "recovery opens the interactive selector")
    for number, kind in [(15, 'users'), (16, 'keys')]:
        actual, output = drive(f"{number}\n\n0\n")
        check(actual == [['access-menu', '--kind', kind]], 'numbered access selector route: ' + kind)
    definitions = (repo / 'lib/pf-start.php').read_text().split('$definitions = [', 1)[1].split('];', 1)[0]
    commands = set(re.findall(r"'([a-z][a-z-]*)'\s*=>\s*\[", definitions))
    # These operations are selected inside the real PHP access menu, exercised
    # in check-access.mjs; the recording shell backend stops at that child.
    access_commands = {'users', 'keys', 'users-disable', 'users-enable', 'keys-disable', 'keys-enable'}
    check(commands - access_commands <= seen_commands, 'every native tool has an exercised menu route')

    # Exercise the actual launcher too, replacing only host dependency paths/checks.
    (root / "lib").mkdir()
    (root / "lib/menu.sh").write_text((repo / "lib/menu.sh").read_text())
    (root / "php").write_text('#!/bin/sh\n' + backend)
    (root / "php").chmod(0o700)
    (root / "lockf").write_text('#!/bin/sh\nprintf "lock\\n" >>"$PF_TEST_LOCK"\nshift 4\nexec "$@"\n')
    (root / "lockf").chmod(0o700)
    (root / "php.ini").touch()
    (root / "config.inc").touch()
    launcher = (repo / "pf-start.sh").read_text().replace('$(uname -s)', 'FreeBSD').replace('$(id -u)', '0')
    for native, fixture in [("/usr/local/bin/php", "php"), ("/usr/local/etc/php.ini", "php.ini"),
                            ("/etc/inc/config.inc", "config.inc"), ("/usr/bin/lockf", "lockf")]:
        launcher = launcher.replace(native, str(root / fixture))
    (root / "pf-start.sh").write_text(launcher)
    for args, expected, locked in [([], [], True), (["audit"], ["audit"], True), (["logs", "--list"], ["logs", "--list"], False),
                                    (["recovery", "--apply"], ["recovery", "--apply"], False),
                                    (["access-menu", "--kind", "users"], ["access-menu", "--kind", "users"], False)]:
        trace.unlink(missing_ok=True)
        locks.unlink(missing_ok=True)
        result = subprocess.run(["/bin/sh", str(root / "pf-start.sh")] + args,
                                input="", text=True, capture_output=True, env=environment, timeout=5)
        check(result.returncode == 0 and calls() == [expected] and locks.exists() == locked,
              "launcher dispatch/lock behavior: " + str(args))
    result = subprocess.run(["/bin/sh", str(root / "pf-start.sh"), "menu"],
                            input="", text=True, capture_output=True, env=environment, timeout=5)
    check(result.returncode != 0 and "interactive terminal" in result.stderr, "explicit menu rejects redirected input")

    trace.unlink(missing_ok=True)
    locks.unlink(missing_ok=True)
    pid, master = pty.fork()
    if pid == 0:
        os.environ.update(environment)
        os.execv("/bin/sh", ["/bin/sh", str(root / "pf-start.sh")])
    captured = b""
    finished = False
    try:
        deadline = time.monotonic() + 8
        sent = False
        while time.monotonic() < deadline:
            if select.select([master], [], [], 0.1)[0]:
                try:
                    chunk = os.read(master, 65536)
                except OSError:
                    break
                if not chunk:
                    break
                captured += chunk
                if not sent and b"Select:" in captured:
                    check(not locks.exists() and not calls(), "interactive menu holds no operation lock while idle")
                    os.write(master, b"1\n\n0\n")
                    sent = True
            done, status = os.waitpid(pid, os.WNOHANG)
            if done:
                finished = True
                break
        # A PTY may report EOF/EIO just before its child becomes waitable.
        # Keep the original deadline and still require the exact exit status.
        while not finished and time.monotonic() < deadline:
            done, status = os.waitpid(pid, os.WNOHANG)
            finished = bool(done)
            if not finished:
                time.sleep(0.01)
        check(finished and os.waitstatus_to_exitcode(status) == 0 and calls() == [["audit"]],
              "no arguments in a real terminal open the menu and return after an operation")
    finally:
        if not finished:
            os.kill(pid, signal.SIGKILL)
            os.waitpid(pid, 0)
        os.close(master)

    class Terminal:
        def __init__(self, flags=()):
            trace.unlink(missing_ok=True)
            private_trace.unlink(missing_ok=True)
            self.pid, self.fd = pty.fork()
            if self.pid == 0:
                os.environ.update(environment)
                os.execv('/bin/sh', ['/bin/sh', *flags, str(root / 'pf-start.sh')])
            self.output = b''
            self.cursor = 0
            self.finished = False
            self.initial_echo = bool(termios.tcgetattr(self.fd)[3] & termios.ECHO)

        def until(self, needle):
            deadline = time.monotonic() + 8
            while time.monotonic() < deadline:
                position = self.output.find(needle, self.cursor)
                if position >= 0:
                    self.cursor = position + len(needle)
                    return
                if select.select([self.fd], [], [], 0.1)[0]:
                    try:
                        chunk = os.read(self.fd, 65536)
                    except OSError:
                        raise AssertionError('terminal closed before the expected prompt')
                    if not chunk:
                        raise AssertionError('terminal closed before the expected prompt')
                    self.output += chunk
            raise AssertionError('terminal prompt timed out')

        def send(self, text):
            os.write(self.fd, text.encode() + b'\n')

        def echo(self):
            return bool(termios.tcgetattr(self.fd)[3] & termios.ECHO)

        def finish(self, expected=0):
            deadline = time.monotonic() + 8
            while time.monotonic() < deadline:
                if select.select([self.fd], [], [], 0.05)[0]:
                    try:
                        self.output += os.read(self.fd, 65536)
                    except OSError:
                        pass
                done, status = os.waitpid(self.pid, os.WNOHANG)
                if done:
                    self.finished = True
                    check(os.waitstatus_to_exitcode(status) == expected, 'menu exits with the expected status')
                    return
            raise AssertionError('terminal exit timed out')

        def close(self):
            if not self.finished:
                os.kill(self.pid, signal.SIGKILL)
                os.waitpid(self.pid, 0)
            os.close(self.fd)

    def enter_default(terminal, value, confirmation=None):
        terminal.send('14')
        terminal.until(b'Select: ')
        terminal.send('1')
        terminal.until(b'Provided default password (hidden; blank cancels): ')
        check(not terminal.echo(), 'default password entry has terminal echo disabled')
        terminal.send(value)
        if value:
            terminal.until(b'Confirm provided default password (hidden): ')
            check(not terminal.echo(), 'password confirmation also has terminal echo disabled')
            terminal.send(value if confirmation is None else confirmation)
        terminal.until(b'Press Enter to return to the menu...')
        check(terminal.echo(), 'terminal echo is restored after password entry')
        terminal.send('')
        terminal.until(b'Select: ')

    def menu_action(terminal, choice):
        terminal.send(choice)
        terminal.until(b'Press Enter to return to the menu...')
        terminal.send('')
        terminal.until(b'Select: ')

    first = "  Fixture '$`\\' ☃ $(touch " + str(root / 'secret-proof') + ")  "
    replacement = 'Replacement fixture ! $() spaces  '
    mismatch = 'Mismatched fixture'
    terminal = Terminal(flags=('-ax',))
    try:
        terminal.until(b'Select: ')
        enter_default(terminal, first)
        menu_action(terminal, '1')
        terminal.send('3')
        terminal.until(b'Usernames separated by spaces')
        terminal.send('')
        terminal.until(b'Limit rotation to passwords matching known defaults [y/N]: ')
        terminal.send('y')
        terminal.until(b'Apply the previewed operation [y/N]: ')
        terminal.send('y')
        terminal.until(b'Press Enter to return to the menu...')
        terminal.send('')
        terminal.until(b'Select: ')
        menu_action(terminal, '11')
        enter_default(terminal, replacement, mismatch)
        menu_action(terminal, '1')
        enter_default(terminal, replacement)
        menu_action(terminal, '1')
        enter_default(terminal, '')
        menu_action(terminal, '1')
        terminal.send('14')
        terminal.until(b'Select: ')
        terminal.send('2')
        terminal.until(b'Press Enter to return to the menu...')
        terminal.send('')
        terminal.until(b'Select: ')
        menu_action(terminal, '1')
        terminal.send('0')
        terminal.finish()
        metadata = [json.loads(line) for line in private_trace.read_text().splitlines()]
        digest = lambda value: hashlib.sha256(value.encode()).hexdigest()
        check([item['digest'] for item in metadata] == [digest(first), digest(first), digest(first), None, digest(first), digest(replacement), digest(replacement), None],
              'audit, preview and apply receive the default; mismatch, replacement, blank cancellation and clear retain the intended value')
        check(all(item['stdin_is_tty'] for item in metadata), 'private-pipe transport keeps stdin on the terminal for native password prompts')
        check(all(not item['exported_secret_vars'] and not item['environment_contains_secret'] and not item['arguments_contain_secret'] for item in metadata),
              'password values never reach environment variables or command arguments, including with sh -a')
        check(all(value.encode() not in terminal.output for value in [first, replacement, mismatch]), 'entry and confirmation never echo the password, including with sh -x')
        check(not (root / 'secret-proof').exists(), 'special characters in the entered password never execute shell commands')
        check(all(first.encode() not in p.read_bytes() and replacement.encode() not in p.read_bytes() for p in root.rglob('*') if p.is_file()),
              'menu and launcher never write the entered passwords to files')
    finally:
        terminal.close()

    terminal = Terminal()
    try:
        terminal.until(b'Select: ')
        menu_action(terminal, '1')
        terminal.send('0')
        terminal.finish()
        metadata = [json.loads(line) for line in private_trace.read_text().splitlines()]
        check(len(metadata) == 1 and metadata[0]['digest'] is None, 'a new menu session starts without the previous default')
    finally:
        terminal.close()

    for action, expected in [('interrupt', 130), ('terminate', 143), ('EOF', 0)]:
        terminal = Terminal()
        try:
            terminal.until(b'Select: ')
            terminal.send('14')
            terminal.until(b'Select: ')
            terminal.send('1')
            terminal.until(b'Provided default password (hidden; blank cancels): ')
            check(not terminal.echo(), action + ' test starts with echo disabled')
            if action == 'interrupt':
                os.write(terminal.fd, b'\x03')
            elif action == 'terminate':
                os.kill(terminal.pid, signal.SIGTERM)
            else:
                os.write(terminal.fd, b'\x04')
                terminal.until(b'Press Enter to return to the menu...')
                os.write(terminal.fd, b'\x04')
            terminal.finish(expected)
            check(terminal.echo() == terminal.initial_echo, action + ' restores the original terminal echo state')
        finally:
            terminal.close()

print(f"{checks} shell menu/launcher checks passed with a simulated backend.")
