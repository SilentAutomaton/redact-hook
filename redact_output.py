#!/usr/bin/env python3
"""PostToolUse hook: redact secrets and PII from tool output before Claude sees it.

Reads stdin JSON {tool_name, tool_input, tool_response},
writes {"hookSpecificOutput": {...}} to stdout.

Every rule has a name, and every replacement says which rule fired
([REDACTED:stripe]), so the name to switch off is visible in the output itself.
Pick the rules in $CLAUDE_CONFIG_DIR/redact.toml; `--list-rules` prints them.

Run `redact_output.py --self-check` to verify both directions: secrets are cut,
ordinary code is not.
"""
import ipaddress, json, os, re, sys
from collections import Counter
from math import log2
from typing import Callable, NamedTuple

try:
    import tomllib
except ImportError:  # config file needs Python 3.11
    tomllib = None

try:
    from re import _parser as _sre
except ImportError:  # Python < 3.11
    import sre_parse as _sre

_PREFIX = re.compile(
    r'(dckr_pat_|tok_|sk-|ghp_|gho_|github_pat_|AKIA|hf_|xoxb-|xoxp-|Bearer\s+'
    r'|SG\.'           # SendGrid
    r'|npm_'           # npm
    r'|pypi-'          # PyPI
    r'|hvs\.'          # HashiCorp Vault service token
    r'|hvb\.'          # HashiCorp Vault batch token
    r'|glpat-'         # GitLab Personal Access Token
    r'|gldt-'          # GitLab Deploy Token
    r'|xapp-'          # Slack app token
    r'|key-'           # Mailgun
    r'|re_'            # Resend
    r'|whsec_'         # Stripe webhook secret
    r'|pat_v\d+\.'     # GitHub fine-grained PAT
    r')'
    r'([A-Za-z0-9_\-\.]{8,})',
    re.IGNORECASE,
)

# AmneziaWG fake init-packet blobs: I1 = <b 0x...hex...>
_AWG_INIT = re.compile(r'<b\s+0x[a-fA-F0-9]{20,}>')

# AmneziaWG obfuscation params — reveal handshake fingerprint
_AWG_PARAMS = re.compile(
    # An MCP result holds the config inside a JSON string, where a line break is the two characters \\n.
    r'(?:^|(?<=\\n))(Jc|Jmin|Jmax|S[1-4]|H[1-4])(\s*=\s*)\d+(?:-\d+)?',
    re.MULTILINE,
)

# Docker registry auth blob in config.json
_DOCKER_AUTH = re.compile(r'("auth"\s*:\s*")[A-Za-z0-9+/]{20,}={0,2}(")')

# Separator must be a real = or : on the same line. A bare space used to join a
# keyword to whatever followed it on the next line.
_SECRET_KEYS = (
    r'password|passwd|secret|api_key|apikey|access_key|private_key|privatekey'
    r'|presharedkey|auth_key|auth_token|access_token|client_secret|token|psk|bearer'
)
_ASSIGNMENT = re.compile(
    r'(?<![A-Za-z])'
    r'(' + _SECRET_KEYS + r')'
    r'[ \t]*[:=][ \t]*'
    r'["\']?([A-Za-z0-9._\-/+]{6,})["\']?(?!\s*\()',
    re.IGNORECASE,
)

# Python reprs, dict literals and JSON: a quoted value after a secret key. Any
# character but the quote counts, which the assignment rule's value class misses.
_PY_REPR = re.compile(
    r'(?<![A-Za-z])(?P<q>[\'"]?)(?:' + _SECRET_KEYS + r')(?P=q)[ \t]*[:=][ \t]*'
    r'(?P<q2>[\'"])(?P<v>(?:(?!(?P=q2))[^\n\\]){4,200})(?P=q2)',
    re.IGNORECASE,
)
# pytest's "+  where 'value' = settings.password" names the value's source.
_PYTEST_WHERE = re.compile(
    r'(\bwhere\s+)([\'"])((?:(?!\2)[^\n\\]){4,200})\2'
    r'(\s*=\s*[\w.()\[\]\'"]*?(?:' + _SECRET_KEYS + r')\b)',
    re.IGNORECASE,
)

# WireGuard / NaCl base64 keys. Anchored to the field name: a bare 44-char
# base64 run is any base64, not a key. HeaderProtectionKey is AmneziaWG 3.1.
_WG_KEY = re.compile(
    r'((?:(?:Private|Public|Preshared|Peer|HeaderProtection)Key\s*=|header protection key\s*:)\s*)[A-Za-z0-9+/]{43}=',
    re.IGNORECASE,
)

# bcrypt / argon2 / scrypt hashes — offline-crackable, treat as secrets
_HASH = re.compile(
    r'\$2[aby]\$\d{2}\$[A-Za-z0-9./]{53}'
    r'|\$(?:argon2(?:id|i|d)|scrypt)\$[A-Za-z0-9$,=+/._\-]{20,}'
    r'|\$(?:1|5|6|7|y|gy|apr1|md5|sha1)\$[A-Za-z0-9./$,=+_\-]{12,}'
)

# ponytail: DOTALL needed — private keys span multiple lines
_SSH_KEY = re.compile(
    r'-----BEGIN [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----'
    r'.*?'
    r'-----END [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----',
    re.DOTALL,
)

# Credentials in a URL, any scheme: postgresql://, amqp://, clickhouse://,
# sftp://, ldap://. The user name stays; only the password is the secret.
_CONN_STR = re.compile(r'([a-z][a-z0-9+.\-]*://[^\s/:@]+:)[^\s/@]+@')

_JWT = re.compile(
    r'eyJ[A-Za-z0-9_\-]{10,}\.eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}'
)

# PII. Phones need the + so version strings and ids are left alone; cards are
# checked by Luhn and by issuer digit, which rules out unix timestamps.
_PHONE = re.compile(r'(?<![\d+])\+\d[\d\s().\-]{7,17}\d(?!\d)')
_CARD = re.compile(r'(?<![\d.])([3-6](?:[ -]?\d){12,18})(?![\d.])')

# Vendor formats. Each is anchored to a prefix no ordinary string carries.
_GOOGLE_API_KEY = re.compile(r'AIza[0-9A-Za-z_\-]{4,}')
_GCP_KEY_ID = re.compile(r'("private_key_id"\s*:\s*")[a-f0-9]{8,}')
_STRIPE = re.compile(r'\b(?:sk|rk|pk)_(?:live|test)_[0-9A-Za-z]{16,}')
_DIGITALOCEAN = re.compile(r'\bdo[opr]_v1_[a-f0-9]{8,}')
_AZURE_STORAGE = re.compile(r'(AccountKey=)[A-Za-z0-9+/]{60,}={0,2}', re.IGNORECASE)
_SLACK_WEBHOOK = re.compile(r'(hooks\.slack\.com/services/)[A-Za-z0-9/]{20,}')
_DISCORD_WEBHOOK = re.compile(r'(discord(?:app)?\.com/api/webhooks/\d+/)[\w\-]{20,}')
_TELEGRAM_BOT = re.compile(r'(?:(?<=/bot)|(?<!\w))\d{8,}:AA[\w\-]*')
# MTProto application credentials and Telethon/Pyrogram session strings. The
# session string alone is a full account takeover, so it outranks the bot token.
_TELEGRAM_API_HASH = re.compile(
    r'((?:api_hash|app_hash|tg_api_hash)\s*[:=]\s*["\']?)[a-f0-9]{8,}',
    re.IGNORECASE,
)
_TELEGRAM_SESSION = re.compile(
    r'((?:string_?session|session_?string|session)\s*[:=]\s*["\']?)[A-Za-z0-9+/=_\-]{80,}',
    re.IGNORECASE,
)

# HTTP request auth. Shows up in `curl -v`, in proxy logs, in MCP transports.
_BASIC_AUTH = re.compile(r'(Authorization:\s*Basic\s+)[A-Za-z0-9+/=]{8,}', re.IGNORECASE)
_AUTH_HEADER = re.compile(
    r'((?:X-)?(?:Api|Auth|Access|Session)[-_](?:Key|Token|Secret)\s*:\s*)[^\s"\'`]{8,}',
    re.IGNORECASE,
)
_COOKIE = re.compile(
    r'((?:Set-)?Cookie:[^\n]*?\b\w*(?:session|sid|token|csrf|auth)\w*\s*=\s*)[^;\s]{8,}',
    re.IGNORECASE,
)

# Credentials on a command line or in ~/.netrc.
_CLI_USERPASS = re.compile(r'((?:-u|--user)\s+[^\s:]+:)\S+')
_CLI_PASSWORD = re.compile(r'(--(?:password|pass|token|api-key)[= ])\S{4,}')
_NETRC = re.compile(
    r'(machine\s+\S+(?:\s+(?:login|account)\s+\S+)?\s+password\s+)[^\s"\'`]+',
    re.IGNORECASE,
)

# Credentials by parameter name in a query string or a urlencoded body. Case and
# the separators -, _ and . are folded, so accessToken, access-token and
# ACCESS.TOKEN are one name.
_QUERY_NAMES = (
    'access_token', 'refresh_token', 'id_token', 'auth_token', 'token', 'api_key',
    'apikey', 'client_secret', 'secret', 'password', 'passwd', 'pwd', 'signature',
    'sig', 'code', 'x_amz_signature', 'x_amz_security_token', 'x_amz_credential',
    'x_goog_signature',
)
_QUERY_PARAM = re.compile(
    r'([?&;](?:' + '|'.join(name.replace('_', '[-_.]?') for name in _QUERY_NAMES) + r')=)'
    r'[^&#\s"\'<>{}$]{4,}',
    re.IGNORECASE,
)

# A password handed straight to a password-setting command. Anchored to the
# command name: a quoted string on its own is prose.
_PW_COMMAND = re.compile(
    r'\b(wgpw|htpasswd|chpasswd|smbpasswd|mkpasswd|openssl\s+passwd)'
    r'([^\n\'"]{0,60}[\'"])([^\'"\n]{4,})([\'"])'
)


# Key material the PEM rule does not cover.
_PUTTY_PPK = re.compile(r'(Private-Lines:\s*\d+\s*\n)(?:[A-Za-z0-9+/=]+[ \t]*\n?)+')
_K8S_KEY_DATA = re.compile(
    r'((?:client-key-data|client-certificate-data)\s*:\s*)[A-Za-z0-9+/=]{20,}'
)
# A wallet seed is 12-24 short words. Anchored to the field name, because a
# bare run of English words is prose.
_BIP39_SEED = re.compile(
    r'((?:mnemonic|seed(?:\s+phrase)?|recovery(?:\s+phrase)?)\s*[:=]\s*)'
    r'(?:[a-z]{3,8}\s+){11,23}[a-z]{3,8}',
    re.IGNORECASE,
)

# Environment variable names. Uppercase only: that is what keeps the Python
# keyword `pass` and argparse's `--token` out of it.
_ENV_SECRET = re.compile(
    r'\b(?![A-Z0-9_]*PUBLIC)((?:[A-Z][A-Z0-9]*_)*(?:PASS|PASSWD|PWD|PASSPHRASE|CREDS|CREDENTIALS'
    r'|SECRET|TOKEN|APIKEY|KEY|DSN|PAT)'
    r'|PGPASSWORD|MYSQL_PWD|SECRET_KEY_BASE)'
    r'[ \t]*=[ \t]*["\']?([^\s"\']{4,})',
)
# Two words that mean one thing in any case. `key` and `auth` are not here on
# purpose; they appear in ordinary code far more often than in secrets.
_SECRET_WORD = re.compile(
    r'\b(passphrase|credentials)\s*[:=]\s*["\']?([A-Za-z0-9._\-/+]{6,})["\']?',
    re.IGNORECASE,
)

# Identity. Off by default: cutting paths and mail addresses breaks ordinary
# work with git log, stack traces and CODEOWNERS.
_EMAIL = re.compile(r'\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b')
_SSN = re.compile(r'\b\d{3}-\d{2}-\d{4}\b')
_IBAN = re.compile(r'\b[A-Z]{2}\d{2}[A-Z0-9]{11,30}\b')
_HOME_PATH = re.compile(r'(/(?:home|Users))/[^/\s:"\']+')
_MAC_ADDR = re.compile(r'\b(?:[0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}\b')
_PUBLIC_IP = re.compile(
    r'\b(?!10\.)(?!127\.)(?!0\.)(?!255\.)(?!169\.254\.)(?!192\.168\.)'
    r'(?!172\.(?:1[6-9]|2\d|3[01])\.)'
    r'\d{1,3}(?:\.\d{1,3}){3}\b'
)

# IPv6. Match the shape, then let ipaddress decide: is_global already rules out
# loopback, link-local, unique-local and the 2001:db8::/32 documentation range.
_PUBLIC_IP6 = re.compile(
    r'(?<![:.\w])[0-9A-Fa-f]{1,4}(?::[0-9A-Fa-f]{0,4}){2,7}(?![:.\w])'
)

# Phone numbers without a country code. Opt-in: this is the shape that also
# fits part numbers and ticket ids, which is why the default rule needs the +.
_PHONE_LOOSE = re.compile(
    r'(?<![\d\-.])(?:\(\d{3}\)[ .\-]?|\d{1,3}[ .\-])?\d{3}[ .\-]\d{2,3}[ .\-]\d{2,4}(?![\d\-.])'
)

# Entropy. Only assignment values, never bare text, and never after a hash
# label. Off by default: it misses about a third of real secrets and invents
# false positives, so the named rules above do the real work.
_ENTROPY = re.compile(
    r'(?<!h1)(?<!md5)(?<!sha1)(?<!sha256)(?<!sha512)'
    r'([:=]\s*["\']?)([A-Za-z0-9+/_\-]{16,128})'
)
_ENTROPY_SKIP = re.compile(
    r'^(?:[0-9a-f]{7,64}'                                       # git sha, digest
    r'|[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}'  # uuid
    r'|[\d._\-]+'                                               # numbers, versions
    r'|v?\d[\w.\-+]*)$',                                        # v1.24.3+build
    re.IGNORECASE,
)

# Terminal escapes and a lone \r inside a token: grep --color, progress output.
# Only the ones between two token characters go, so colour around words stays.
_CONTROL_SPLIT = re.compile(
    r'(?<=[\w.\-+/=])'
    r'(?:\x1b\[[0-?]*[ -/]*[@-~]|\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)|\r(?!\n))+'
    r'(?=[\w.\-+/=])'
)

# Commands whose whole output is secrets: an environment dump, or a secrets file
# printed. For those the entropy rule runs on that one result.
_ENV_DUMP = re.compile(
    r'(?:^|[\s;&|(`\'"])(?:env|printenv(?:\s+\w+)?|set|export\s+-p|declare\s+-[px]+)'
    r'\s*(?=$|[;&|)`\'"])'
    r'|\b(?:cat|less|more|head|tail|bat|strings)\b[^;&|\n]*?(?<![\w.-])'
    r'(?:\.env(?:\.[\w.-]+)?|\.envrc|\.netrc|\.pgpass|credentials(?:\.json)?)(?![\w.-])',
    re.MULTILINE,
)


def _dumps_env(command: str) -> bool:
    return bool(_ENV_DUMP.search(command))


def _random_enough(value: str) -> bool:
    """A secret is long or has digits. `re.compile` and `npm_check.py` are neither."""
    return len(value) >= 16 or any(c.isdigit() for c in value)


def _luhn_ok(digits: str) -> bool:
    total = 0
    for index, char in enumerate(reversed(digits)):
        digit = int(char)
        if index % 2:
            digit *= 2
            if digit > 9:
                digit -= 9
        total += digit
    return total % 10 == 0



def _redact_card(match: re.Match) -> str:
    digits = re.sub(r'[ -]', '', match.group(1))
    if 13 <= len(digits) <= 19 and _luhn_ok(digits):
        return '[REDACTED:card]'
    return match.group(0)


def _shannon(value: str) -> float:
    counts = Counter(value)
    size = len(value)
    return -sum((n / size) * log2(n / size) for n in counts.values())


def _redact_entropy(match: re.Match) -> str:
    value = match.group(2)
    if _ENTROPY_SKIP.match(value) or _shannon(value) < 3.5:
        return match.group(0)
    return match.group(1) + '[REDACTED:entropy]'


def _redact_ip6(match: re.Match) -> str:
    try:
        address = ipaddress.IPv6Address(match.group(0))
    except ValueError:
        return match.group(0)
    return '[REDACTED:public_ip6]' if address.is_global else match.group(0)


def _redact_pw_command(match: re.Match) -> str:
    value = match.group(3)
    if value.startswith('$') or not _random_enough(value):
        return match.group(0)
    return f'{match.group(1)}{match.group(2)}[REDACTED:pw_command]{match.group(4)}'


def _redact_repr(match: re.Match) -> str:
    value = match.group('v')
    if value[0] in '${<%' or not _random_enough(value):  # ${VAR}, {{ tpl }}, <placeholder>, %s
        return match.group(0)
    if re.fullmatch(r'\[REDACTED:\w+\]', value):  # an earlier rule already cut all of it
        return match.group(0)
    head = match.group(0)[:match.start('v') - match.start()]
    return f"{head}[REDACTED:py_repr]{match.group('q2')}"


def _redact_where(match: re.Match) -> str:
    if not _random_enough(match.group(3)):
        return match.group(0)
    quote = match.group(2)
    return f'{match.group(1)}{quote}[REDACTED:pytest_where]{quote}{match.group(4)}'


def _keyed(name: str) -> Callable[[re.Match], str]:
    """Assignment-shaped rules: cut the value only when it looks random."""
    def repl(match: re.Match) -> str:
        if not _random_enough(match.group(2)):
            return match.group(0)
        whole, start = match.group(0), match.start()
        return f'{whole[:match.start(2) - start]}[REDACTED:{name}]{whole[match.end(2) - start:]}'
    return repl


def _prefixed(match: re.Match) -> str:
    if not _random_enough(match.group(2)):
        return match.group(0)
    return match.group(1) + '[REDACTED:prefix]'


class Rule(NamedTuple):
    name: str
    pattern: re.Pattern
    repl: object          # replacement template, or a callable taking the match
    on: bool = True       # part of the default set
    need: tuple = ()      # lowercase literals; with none of them in the text the rule is skipped


# Order matters. Structural and vendor rules run before the generic assignment
# and prefix rules, so the placeholder names the most specific rule that fits.
_RULES = (
    Rule('ssh_key', _SSH_KEY, '[REDACTED:ssh_key]', need=('private key',)),
    Rule('putty_ppk', _PUTTY_PPK, '\\1[REDACTED:putty_ppk]\n', need=('private-lines',)),
    Rule('awg_init', _AWG_INIT, '[REDACTED:awg_init]', need=('<b',)),
    Rule('awg_params', _AWG_PARAMS, '\\1\\2[REDACTED:awg_params]'),
    Rule('wg_key', _WG_KEY, '\\1[REDACTED:wg_key]', need=('key',)),
    Rule('hash', _HASH, '[REDACTED:hash]', need=('$',)),
    Rule('docker_auth', _DOCKER_AUTH, '\\1[REDACTED:docker_auth]\\2', need=('"auth"',)),
    Rule('k8s_key_data', _K8S_KEY_DATA, '\\1[REDACTED:k8s_key_data]', need=('-data',)),
    Rule('gcp_key_id', _GCP_KEY_ID, '\\1[REDACTED:gcp_key_id]', need=('private_key_id',)),
    Rule('azure_storage', _AZURE_STORAGE, '\\1[REDACTED:azure_storage]', need=('accountkey=',)),
    Rule('google_api_key', _GOOGLE_API_KEY, '[REDACTED:google_api_key]', need=('aiza',)),
    Rule('stripe', _STRIPE, '[REDACTED:stripe]', need=('_live_', '_test_')),
    Rule('digitalocean', _DIGITALOCEAN, '[REDACTED:digitalocean]', need=('_v1_',)),
    Rule('telegram_bot', _TELEGRAM_BOT, '[REDACTED:telegram_bot]', need=(':aa',)),
    Rule('telegram_session', _TELEGRAM_SESSION, '\\1[REDACTED:telegram_session]', need=('session',)),
    Rule('telegram_api_hash', _TELEGRAM_API_HASH, '\\1[REDACTED:telegram_api_hash]', need=('_hash',)),
    Rule('slack_webhook', _SLACK_WEBHOOK, '\\1[REDACTED:slack_webhook]', need=('hooks.slack.com',)),
    Rule('discord_webhook', _DISCORD_WEBHOOK, '\\1[REDACTED:discord_webhook]', need=('/api/webhooks/',)),
    Rule('basic_auth', _BASIC_AUTH, '\\1[REDACTED:basic_auth]', need=('basic',)),
    Rule('auth_header', _AUTH_HEADER, '\\1[REDACTED:auth_header]'),
    Rule('cookie', _COOKIE, '\\1[REDACTED:cookie]', need=('cookie',)),
    Rule('netrc', _NETRC, '\\1[REDACTED:netrc]', need=('machine',)),
    Rule('cli_userpass', _CLI_USERPASS, '\\1[REDACTED:cli_userpass]', need=('-u', '--user')),
    Rule('cli_password', _CLI_PASSWORD, '\\1[REDACTED:cli_password]', need=('--',)),
    Rule('query_param', _QUERY_PARAM, '\\1[REDACTED:query_param]'),
    Rule('pw_command', _PW_COMMAND, _redact_pw_command, need=('wgpw', 'passwd')),
    Rule('bip39_seed', _BIP39_SEED, '\\1[REDACTED:bip39_seed]', need=('mnemonic', 'seed', 'recovery')),
    Rule('env_secret', _ENV_SECRET, _keyed('env_secret')),
    Rule('secret_word', _SECRET_WORD, _keyed('secret_word'), need=('passphrase', 'credentials')),
    # ponytail: assignment before prefix — avoids double-[REDACTED] when both match same value
    Rule('assignment', _ASSIGNMENT, _keyed('assignment')),
    Rule('py_repr', _PY_REPR, _redact_repr),
    Rule('pytest_where', _PYTEST_WHERE, _redact_where, need=('where',)),
    Rule('prefix', _PREFIX, _prefixed),
    Rule('conn_str', _CONN_STR, '\\1[REDACTED:conn_str]@', need=('://',)),
    Rule('jwt', _JWT, '[REDACTED:jwt]', need=('eyj',)),
    Rule('phone', _PHONE, '[REDACTED:phone]', need=('+',)),
    Rule('card', _CARD, _redact_card),
    # Off by default.
    Rule('email', _EMAIL, '[REDACTED:email]', False),
    Rule('ssn', _SSN, '[REDACTED:ssn]', False),
    Rule('iban', _IBAN, '[REDACTED:iban]', False),
    Rule('home_path', _HOME_PATH, '\\1/[REDACTED:home_path]', False),
    Rule('mac_addr', _MAC_ADDR, '[REDACTED:mac_addr]', False),
    Rule('public_ip', _PUBLIC_IP, '[REDACTED:public_ip]', False),
    Rule('public_ip6', _PUBLIC_IP6, _redact_ip6, False),
    Rule('phone_loose', _PHONE_LOOSE, '[REDACTED:phone_loose]', False),
    Rule('entropy', _ENTROPY, _redact_entropy, False),
)

_DEFAULT_RULES = tuple(rule for rule in _RULES if rule.on)


def _guard(rule, allow, mask=False):
    """Single place the allowlist applies: an allowed match is left alone."""
    def sub(match: re.Match) -> str:
        whole = match.group(0)
        if any(pattern.search(whole) for pattern in allow):
            return whole
        out = rule.repl(match) if callable(rule.repl) else match.expand(rule.repl)
        # Partial mode keeps a whole-token match recognisable: sk-pro...WXYZ.
        # A backreference rule masks a value behind a key and has no token to trim.
        token = out == f'[REDACTED:{rule.name}]' or (rule.name == 'prefix' and out != whole)
        if mask and token and len(whole) >= 18 and '\n' not in whole and rule.name != 'secret_file':
            return f'{whole[:6]}...{whole[-4:]}'
        return out
    return sub


# A partial mask already in the text, ours or another tool's. It is hidden from
# the rules, so a second pass does not swallow it.
# ponytail: shape heuristic; a mask whose head holds a space (phone, card) is cut again.
_MASKED = re.compile(r'(?<![\w.\-])[\w.\-+/$]{2,6}\.\.\.[\w\-+/=]{4}(?![\w\-])')
_HIDDEN = re.compile(r'\x00RM(\d+)\x00')


def redact_regex(text: str, rules=None, allow=(), mask=False) -> str:
    text = _CONTROL_SPLIT.sub('', text)
    kept = []

    def hide(match: re.Match) -> str:
        kept.append(match.group(0))
        return f'\x00RM{len(kept) - 1}\x00'

    if '...' in text:
        text = _MASKED.sub(hide, text)
    lower = text.lower()
    for rule in _DEFAULT_RULES if rules is None else rules:
        if rule.need and not any(literal in lower for literal in rule.need):
            continue
        text = rule.pattern.sub(_guard(rule, allow, mask), text)
    if not kept:
        return text
    return _HIDDEN.sub(lambda m: kept[int(m.group(1))] if int(m.group(1)) < len(kept) else m.group(0), text)


def _env_list(name: str) -> set:
    return {part.strip() for part in os.environ.get(name, "").split(",") if part.strip()}


def _config_file(name: str) -> str:
    """$CLAUDE_CONFIG_DIR/<name>, then the old ~/.claude/<name>."""
    default = os.path.expanduser(os.path.join("~/.claude", name))
    config_dir = os.environ.get("CLAUDE_CONFIG_DIR")
    if not config_dir:
        return default
    path = os.path.join(os.path.expanduser(config_dir), name)
    return path if os.path.exists(path) else default


def _config_path() -> str:
    return os.environ.get("REDACT_CONFIG") or _config_file("redact.toml")


def load_secrets() -> list:
    """redact.secrets: exact values, one per line. A value is never printed."""
    path = _config_file("redact.secrets")
    try:
        if os.stat(path).st_mode & 0o077:
            print(f"redact: {path} is readable by other users, chmod 600 it", file=sys.stderr)
        with open(path, encoding="utf-8") as handle:
            lines = [line.rstrip("\r") for line in handle.read().split("\n")]
    except FileNotFoundError:
        return []
    except (OSError, UnicodeDecodeError) as exc:
        print(f"redact: cannot read {path}: {type(exc).__name__}", file=sys.stderr)
        return []
    short = sum(1 for line in lines if 0 < len(line) < 4)
    if short:
        print(f"redact: skipping {short} value(s) shorter than 4 characters in {path}", file=sys.stderr)
    return [line for line in lines if len(line) >= 4]


def exact_rule(values):
    """Longest first, so a value that contains another is cut whole."""
    values = sorted(set(values), key=len, reverse=True)
    if not values:
        return None
    return Rule('secret_file', re.compile("|".join(map(re.escape, values))), '[REDACTED:secret_file]')


def load_config() -> dict:
    """A broken config must never take the hook down."""
    path = _config_path()
    if not os.path.exists(path):
        return {}
    if tomllib is None:
        print("redact: config needs Python 3.11 or newer, using defaults", file=sys.stderr)
        return {}
    try:
        with open(path, "rb") as handle:
            return tomllib.load(handle)
    except Exception as exc:
        print(f"redact: cannot read {path}: {exc}", file=sys.stderr)
        return {}


def _nested_repeat(items, inside=False) -> bool:
    """(a+)+ and its kin: an unbounded repeat inside another backtracks exponentially."""
    for op, av in items:
        if op in (_sre.MAX_REPEAT, _sre.MIN_REPEAT):
            unbounded = av[1] == _sre.MAXREPEAT
            if unbounded and inside:
                return True
            if _nested_repeat(av[2], inside or unbounded):
                return True
            continue
        for child in av if isinstance(av, (tuple, list)) else ():
            subs = child if isinstance(child, list) else [child]
            if any(isinstance(sub, _sre.SubPattern) and _nested_repeat(sub, inside) for sub in subs):
                return True
    return False


def active_rules(config: dict, aggressive=False) -> tuple:
    off = set(config.get("disable", [])) | _env_list("REDACT_DISABLE")
    on = set(config.get("enable", [])) | _env_list("REDACT_ENABLE")
    if aggressive or os.environ.get("REDACT_AGGRESSIVE"):
        on.add("entropy")
    rules = [r for r in _RULES if (r.on or r.name in on) and r.name not in off]
    for spec in config.get("rule", []):
        name = spec.get("name", "custom")
        if name in off:
            continue
        try:
            pattern = re.compile(spec["pattern"])
        except (KeyError, re.error) as exc:
            print(f"redact: skipping rule {name!r}: {exc}", file=sys.stderr)
            continue
        if _nested_repeat(_sre.parse(spec["pattern"])):
            print(f"redact: skipping rule {name!r}: nested unbounded repeat can hang the hook",
                  file=sys.stderr)
            continue
        rules.append(Rule(name, pattern, spec.get("replacement", f"[REDACTED:{name}]")))
    return tuple(rules)


def allow_patterns(config: dict) -> tuple:
    out = []
    for expr in config.get("allow", []):
        try:
            out.append(re.compile(expr))
        except re.error as exc:
            print(f"redact: skipping allow {expr!r}: {exc}", file=sys.stderr)
    return tuple(out)


def _redact_tree(value, redact):
    """Redact every string leaf and keep the shape: CC checks it against the tool's schema."""
    if isinstance(value, str):
        return redact(value)
    if isinstance(value, dict):
        return {k: v if k == "base64" else _redact_tree(v, redact) for k, v in value.items()}
    if isinstance(value, list):
        return [_redact_tree(v, redact) for v in value]
    return value


# These return only what the model or the user wrote, so nothing new reaches the model.
_SKIP_DEFAULT = "WebFetch,WebSearch,Write,ToolSearch,ExitPlanMode,AskUserQuestion"
_SKIP_TOOLS = frozenset(os.environ.get("REDACT_SKIP_TOOLS", _SKIP_DEFAULT).split(","))

# One sample per default rule. Every value here is invented.
_MUST_CUT = [
    ('ssh_key', "-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXk=\n-----END OPENSSH PRIVATE KEY-----"),
    ('putty_ppk', "Private-Lines: 2\nAAAAgQCabcdefghijklmnop\nQQQQbbbbccccddddeeee\n"),
    ('awg_init', "I1 = <b 0x52454347abcdef0123456789abcdef>"),
    ('awg_params', "Jc = 5\nJmin = 10\nS1 = 37"),
    ('awg_params', "S3 = 41\nS4 = 19\nH1 = 1000000-1000999"),
    ('awg_params', '{"stdout": "[Interface]\\nJc = 5\\nH2 = 2000000-2000999\\n"}'),
    ('wg_key', "PresharedKey = AbCdEf0123456789ghijklmnopqrstuvwxyzABCDEFG="),
    ('wg_key', "HeaderProtection" + "Key = " + "Bc3" * 14 + "D="),
    ('wg_key', "  header protection key: " + "Bc3" * 14 + "D="),
    ('hash', "root:$2b$12$AbCdEf0123456789ghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQ:0:0"),
    ('docker_auth', '{"auths":{"registry.local":{"auth":"dXNlcjpteXBhc3N3b3JkMTIzNDU2"}}}'),
    ('k8s_key_data', "    client-key-data: LS0tLS1CRUdJTiBSU0EgUFJJVkFURSBLRVktLS0tLQo="),
    ('gcp_key_id', '"private_key_id": "1a2b3c4d5e6f7a8b9c0d1e2f3a4b5c6d7e8f9a0b"'),
    ('azure_storage', "AccountKey=AbCdEf0123456789ghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ012=="),
    ('google_api_key', "GOOGLE_MAPS AIzaAbCdEf0123456789ghijklmnopqrstuvwxy"),
    ('stripe', "charge with sk_live_AbCdEf0123456789ghij"),
    # Assembled, never written out: a literal do*_v1_ fixture trips secret scanners.
    ('digitalocean', "token " + "do" + "p_v1_" + "d0" * 32),
    ('telegram_bot', "bot 123456789:AAAbCdEf0123456789ghijklmnopqrstuvw"),
    ('telegram_bot', "https://api.telegram.org/bot123456789:AAAbCdEf0123456789ghijklmnopqrstuvw/sendMessage"),
    ('telegram_session', "SESSION_STRING=1BVtsOKcBu0YAbCdEf0123456789ghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789abcd"),
    ('telegram_api_hash', "api_hash = 0123456789abcdef0123456789abcdef"),
    ('slack_webhook', "https://hooks.slack.com/services/T00000000/B00000000/AbCdEf0123456789ghij"),
    ('discord_webhook', "https://discord.com/api/webhooks/123456789012345678/AbCdEf0123456789ghij"),
    ('basic_auth', "Authorization: Basic dXNlcjpzZWNyZXRwYXNzd29yZA=="),
    ('auth_header', "X-Api-Key: AbCdEf0123456789ghij"),
    ('cookie', "Set-Cookie: sessionid=8xk2mfq9wz1p4v7b3n5j6h0g; Path=/"),
    ('netrc', "machine api.example.com login bob password s3cr3tpassw0rd"),
    ('cli_userpass', "curl -u admin:s3cr3tpassw0rd https://api.example.com"),
    ('cli_password', "mysqldump --password=s3cr3tpassw0rd appdb"),
    ('pw_command', "docker run wg-easy wgpw 'Tr0ub4dor-Stapler-91'"),
    ('hash', "root:$6$rounds=5000$abcdefgh$" + "x" * 86 + ":19000:0:99999:7:::"),
    ('bip39_seed', "mnemonic: legal winner thank year wave sausage worth useful legal winner thank yellow"),
    ('env_secret', "DB_PASS=hunter2xyz"),
    ('secret_word', "passphrase=correcthorsebattery"),
    ('assignment', "password=hunter2xyz"),
    ('prefix', "pushed with ghp_AbCdEf0123456789ghijklmnopqrstuvwxyz"),
    ('conn_str', "postgresql://app:s3cr3tpassw0rd@db.local/app"),
    ('jwt', "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.AbCdEf0123456789ghij"),
    ('phone', "call +7 999 123-45-67 now"),
    ('card', "card 4111 1111 1111 1111 on file"),
    # Cut in half by an upstream truncation. Assembled, never written out.
    ('telegram_bot', "https://api.telegram.org/" + "bot" + "1234567890:" + "AA" + "Bc3dEfGhIjKlMnOp"),
    ('google_api_key', "key=" + "AIza" + "SyD9xQv7Lm"),
    ('digitalocean', "token " + "do" + "p_v1_" + "d0" * 10),
    ('telegram_api_hash', "api_hash = " + "a1b2c3d4e5f6a7b8"),
    ('gcp_key_id', '"private_key_id": "' + "a1b2c3d4e5f6a7b8"),
]

_MUST_CUT += [
    ('query_param', "GET /cb?state=xyz&code=" + "4f9a1c2e7b"),
    ('query_param', "https://api.example.com/v1/items?accessToken=" + "Qm9vazEyMzQ1"),
    ('query_param', "grant_type=refresh&client-secret=" + "hunter22abc"),
    ('query_param', "s3.amazonaws.com/f?X-Amz-Signature=" + "0a1b2c3d4e5f"),
]

_MUST_CUT += [
    ('py_repr', "Config(api_key='" + "p@ss!w0rd#2x" + "', debug=True)"),
    ('py_repr', "{'client_secret': '" + "a1b2 c3d4 e5f6" + "', 'id': 7}"),
    ('py_repr', '{"token": "' + "Zm9v!YmFy#9" + '"}'),
    ('pytest_where', "E       +  where '" + "hunter2abc9" + "' = settings.password"),
]

# Split by terminal escapes, as grep --color and progress output leave them.
_MUST_CUT += [
    ('prefix', "ghp_" + "Ab12" + "\x1b[1m" + "Cd34Ef56Gh78"),
    ('env_secret', "DB_" + "\x1b[01;31m\x1b[K" + "PASS" + "\x1b[m\x1b[K" + "=Xk7pQ2mZr9Tv"),
    ('prefix', "ghp_" + "Ab12" + "\r" + "Cd34Ef56Gh78"),
]

# Ordinary output that must come back byte-identical under the default rules.
_MUST_KEEP = [
    "press the key S3 = the third switch",
    "the header protection key: see the manual",
    "rows H1 = 5 are counted in the loop",
    "\x1b[32mOK\x1b[0m done\r\n",
    "50%\r60%\r100%",
    "E       assert 'expected' == 'actual'",
    "E       +  where 'Alice' = user.name",
    '{"password": "${DB_PASSWORD}", "token": "string"}',
    "password: '{{ vault_db_password }}'",
    "GET /search?q=hello&page=2&sort=desc",
    'url = f"{base}?token={token}"',
    "https://example.com/?ref=newsletter",
    "curl -s 'https://api.example.com/?token=$TOKEN'",
    "_DOCKER_AUTH = re.compile(r'x')",
    "config = {'key': 'value', 'token': 'placeholder'}",
    "auth: enabled\ntoken: ${GITHUB_TOKEN}",
    "PASSWORD=$DB_PASSWORD",
    "PASSWORD = os.environ.get('X')",
    "parser.add_argument('--token', help='api token')",
    "commit 9fceb02d0ae598e95dc970b74767f19372d61af8",
        "sha256:e2fc4e5012d16e7fe466f5291c476431beaa1f9b90a5c2125b493ed28e2aba57",
        "id: 550e8400-e29b-41d4-a716-446655440000",
    "2026-09-05T13:07:41.123456Z",
    "ts 1757000000000 ms",
    "v1.24.3+build.20260905",
    "0.0.0.0:8080->80/tcp, :::5432->5432/tcp",
    "inet 192.168.1.42/24 brd 192.168.1.255",
    "aGVsbG8gd29ybGQgdGhpcyBpcyBiYXNlNjQgcGFkZGluZ3M=",
    "checks/npm_check.py",
    "systemd-ask-password --echo",
    "except: pass\nprint(count)",
    "User: John Smith <john@company.internal>",
    "kernel 7.1.11-zen1-1-zen",
        "h1:AbCdEf0123456789ghijklmnopqrstuvwxyzABCDEFG=",
    "pytest -k 'test_token_parsing'",
    "curl --user-agent claude/1 https://example.com",
    "License: MIT",
    "PUBLIC_KEY=ssh-ed25519",
    "htpasswd -c /etc/nginx/.htpasswd admin",
    'openssl passwd -6 "$PASS"',

]

# Rules that are off by default: one sample each, checked with the rule on.
_OPTIN_CUT = [
    ('email', "reach bob@example.org for access"),
    ('ssn', "SSN: 123-45-6789"),
    ('iban', "IBAN: DE89370400440532013000"),
    ('home_path', "reading /home/jsmith/.config/app.toml"),
    ('mac_addr', "link/ether a4:83:e7:1b:2c:3d brd ff:ff:ff:ff:ff:ff"),
    ('public_ip', "connected from 203.0.113.47:44321"),
    ('public_ip6', "inet6 2a01:4f8:1c1c:abcd::1/64 scope global"),
    ('phone_loose', "call 415-555-0142 for support"),
    ('entropy', "OPAQUE=Xk7pQ2mZr9TvB4nLs6WyD3fH8jCe1AuG"),
]

# The noisy rules get a keep list of their own, checked with the rule on.
_RULE_KEEP = {
    'entropy': [
        "sha256:e2fc4e5012d16e7fe466f5291c476431beaa1f9b90a5c2125b493ed28e2aba57",
        "h1:AbCdEf0123456789ghijklmnopqrstuvwxyzABCDEFG=",
        "id: 550e8400-e29b-41d4-a716-446655440000",
        "commit 9fceb02d0ae598e95dc970b74767f19372d61af8",
    ],
    'public_ip6': [
        "inet6 ::1/128 scope host",
        "inet6 fe80::1e69:7aff:fe3c:1/64 scope link",
        "inet6 fd00:1234::5/64 scope global",
        "docs use 2001:db8::1 as the example address",
        "started 12:34:56, link/ether 00:11:22:33:44:55",
    ],
}


# One tool_response per shape Claude Code sends. Each must come back with the
# same keys and types, and without the secret.
_LEAK = "password=" + "Xk7pQ2mZr9Tv"
_SHAPES = [
    {"type": "text", "file": {"filePath": "/x/.env", "content": _LEAK, "numLines": 1, "totalLines": 1}},
    {"stdout": _LEAK, "stderr": "", "interrupted": False, "isImage": False},
    {"filePath": "/x/app.py", "oldString": "a", "newString": "b", "originalFile": _LEAK,
     "structuredPatch": [{"oldStart": 1, "lines": ["-a", "+" + _LEAK]}], "userModified": False},
    [{"type": "text", "text": _LEAK}],
    _LEAK,
]

# Exact values from redact.secrets, matched literally, the longest first.
_EXACT = [
    ("login Tr0ub4dor&3 extra ok", "login [REDACTED:secret_file] ok"),
    ("pw=Tr0ub4dor&3;", "pw=[REDACTED:secret_file];"),
    ("Tr0ub4dor 3 is not it", "Tr0ub4dor 3 is not it"),
]

# Only the value goes; quotes, separators and what follows stay. Assembled.
_VAL = "Xk7pQ2mZ" + "r9TvB4nL"
_EXACT_CUT = [
    ('"X-Api-Key: ' + _VAL + '"),', '"X-Api-Key: [REDACTED:auth_header]"),'),
    ('"machine h login u password ' + _VAL + '"),', '"machine h login u password [REDACTED:netrc]"),'),
    ('"passphrase=' + _VAL + '"),', '"passphrase=[REDACTED:secret_word]"),'),
    ("password: '" + _VAL + "',", "password: '[REDACTED:assignment]',"),
    ('DB_PASS="' + _VAL + '"', 'DB_PASS="[REDACTED:env_secret]"'),
]

_COMMANDS = [
    ("env", True),
    ("sudo printenv | sort", True),
    ("printenv API_KEY", True),
    ("ssh prod 'env'", True),
    ("docker exec -it app env", True),
    ("export -p", True),
    ("cat app/.env.local", True),
    ("tail -n 20 ~/.netrc && echo", True),
    ("env FOO=1 make test", False),
    ("cat README.md", False),
    ("cat .envoy.yaml", False),
    ("git config --unset user.name", False),
]

# Default and partial output for one whole-match rule and for prefix. Assembled,
# never written out.
_STRIPE_SAMPLE = "sk_" + "live_" + "Xk7pQ2mZr9TvB4nLs6WyD3fH"
_GHP_SAMPLE = "ghp_" + "16C7e42F292c6912E7710c838347Ae178B4a"
_MASK = [
    ("charge with " + _STRIPE_SAMPLE, "charge with [REDACTED:stripe]", "charge with sk_liv...D3fH"),
    ("pushed with " + _GHP_SAMPLE, "pushed with ghp_[REDACTED:prefix]", "pushed with ghp_16...8B4a"),
    ("wg PrivateKey = " + "A" * 43 + "=", "wg PrivateKey = [REDACTED:wg_key]", "wg PrivateKey = [REDACTED:wg_key]"),
]
# Masks another tool wrote must survive a pass.
_MASK_KEEP = ["key sk-pro...WXYZ", "key sk-pro...1234 in log", "token: ghp_ab...9f3c"]

_NESTED = [
    (r'(a+)+', True),
    (r'(\w+\s?)*', True),
    (r'(?:x|(y*))+z', True),
    (r'ACME-\d{6}', False),
    (r'(ab)+c*', False),
    (r'(\d{2,5}-)+', False),
]


def _same_shape(a, b) -> bool:
    if isinstance(a, dict):
        return isinstance(b, dict) and a.keys() == b.keys() and all(_same_shape(a[k], b[k]) for k in a)
    if isinstance(a, list):
        return isinstance(b, list) and len(a) == len(b) and all(map(_same_shape, a, b))
    return type(a) is type(b)


def self_check() -> int:
    bad = []
    for name, sample in _MUST_CUT:
        out = redact_regex(sample)
        if f'[REDACTED:{name}]' not in out:
            bad.append(f"rule {name} did not fire on its own sample")
    covered = {name for name, _ in _MUST_CUT}
    for rule in _DEFAULT_RULES:
        if rule.name not in covered:
            bad.append(f"rule {rule.name} has no _MUST_CUT sample")
    for sample in _MUST_KEEP:
        out = redact_regex(sample)
        if out != sample:
            bad.append(f"mangled: {sample!r} -> {out!r}")
    for name, sample in _OPTIN_CUT:
        rules = tuple(r for r in _RULES if r.name == name)
        if f'[REDACTED:{name}]' not in redact_regex(sample, rules):
            bad.append(f"opt-in rule {name} did not fire on its own sample")
    for name, samples in _RULE_KEEP.items():
        rules = tuple(r for r in _RULES if r.name == name)
        for sample in samples:
            out = redact_regex(sample, rules)
            if out != sample:
                bad.append(f"{name} mangled: {sample!r} -> {out!r}")
    for expr, nested in _NESTED:
        if _nested_repeat(_sre.parse(expr)) != nested:
            bad.append(f"nested repeat check wrong on {expr!r}")
    exact = (exact_rule(["Tr0ub4dor&3", "Tr0ub4dor&3 extra", "p4ss"]),)
    for sample, want in _EXACT:
        if redact_regex(sample, exact) != want:
            bad.append(f"secret_file wrong on {sample!r}")
    for sample, want in _EXACT_CUT:
        out = redact_regex(sample)
        if out != want:
            bad.append(f"cut too much: {sample!r} -> {out!r}")
    for command, dump in _COMMANDS:
        if _dumps_env(command) != dump:
            bad.append(f"env dump check wrong on {command!r}")
    for sample, full, partial in _MASK:
        if redact_regex(sample) != full or redact_regex(sample, mask=True) != partial:
            bad.append(f"mask mode wrong on {sample!r}")
        for mask in (False, True):
            if redact_regex(partial, mask=mask) != partial:
                bad.append(f"partial mask not stable: {partial!r}")
    for sample in _MASK_KEEP:
        if redact_regex(sample) != sample:
            bad.append(f"partial mask swallowed: {sample!r}")
    for shape in _SHAPES:
        out = _redact_tree(shape, redact_regex)
        if not _same_shape(shape, out) or _LEAK[9:] in json.dumps(out):
            bad.append(f"response shape broken or not redacted: {json.dumps(out)[:80]}")

    codex = {"turn_id": "t", "tool_name": "Bash", "tool_response": _LEAK}
    if hook_output(codex, _LEAK) is not None:
        bad.append("codex: clean output must give no reply")
    blocked = hook_output(codex, redact_regex(_LEAK))
    if blocked.get("decision") != "block" or _LEAK[9:] in blocked["reason"]:
        bad.append("codex: shell output with a secret must be blocked")
    mcp = hook_output({**codex, "tool_name": "mcp__x__y"}, {"content": []})
    if "updatedMCPToolOutput" not in mcp["hookSpecificOutput"]:
        bad.append("codex: MCP output must be replaced")

    for line in bad:
        print(line)
    print(f"{len(_MUST_CUT)} secrets, {len(_MUST_KEEP)} clean samples, "
          f"{len(_OPTIN_CUT)} opt-in, {len(bad)} failures")
    return 1 if bad else 0


def list_rules() -> int:
    active = {rule.name for rule in active_rules(load_config())}
    for rule in _RULES:
        print(f"{'on ' if rule.name in active else 'off'}  {rule.name}")
    return 0


def hook_output(data, updated):
    if "turn_id" not in data:
        return {"hookSpecificOutput": {"hookEventName": "PostToolUse", "updatedToolOutput": updated}}
    # Codex rejects unknown keys and can replace only MCP results; any other tool is blocked
    # and the model gets the redacted copy as the reason.
    if updated == data.get("tool_response"):
        return None
    if str(data.get("tool_name", "")).startswith("mcp__"):
        return {"hookSpecificOutput": {"hookEventName": "PostToolUse", "updatedMCPToolOutput": updated}}
    text = updated if isinstance(updated, str) else json.dumps(updated)
    return {"decision": "block", "reason": "The output held secrets. Redacted copy:\n" + text}


def main() -> None:
    data = json.load(sys.stdin)
    if data.get("tool_name") in _SKIP_TOOLS:
        return
    config = load_config()
    command = (data.get("tool_input") or {}).get("command")
    dump = isinstance(command, str) and _dumps_env(command)
    rules, allow = active_rules(config, dump), allow_patterns(config)
    exact = exact_rule(load_secrets())
    if exact:
        rules = (exact,) + rules
    mask = (os.environ.get("REDACT_MASK") or config.get("mask", "")) == "partial"
    updated = _redact_tree(data.get("tool_response", ""), lambda text: redact_regex(text, rules, allow, mask))
    out = hook_output(data, updated)
    if out:
        print(json.dumps(out))


if __name__ == "__main__":
    if "--self-check" in sys.argv:
        sys.exit(self_check())
    if "--list-rules" in sys.argv:
        sys.exit(list_rules())
    main()
