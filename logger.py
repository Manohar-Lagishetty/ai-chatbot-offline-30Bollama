"""
Centralised logging for the chatbot.

Three log files, all in  logs/
  access.log   – every login, logout, session event (INFO)
  security.log – failed logins, unauthorised access, flagged messages (WARNING+)
  error.log    – unhandled exceptions / 500 errors (ERROR+)

Each line is plain human-readable text:
  2026-12-23 11:25:04  INFO     [ACCESS]    user=manohar  ip=127.0.0.1  event=LOGIN_SUCCESS
"""

import re
import logging
import os
from logging.handlers import RotatingFileHandler

# ── Setup ──────────────────────────────────────────────────────────────────────
LOG_DIR = os.path.join(os.path.dirname(__file__), "logs")
os.makedirs(LOG_DIR, exist_ok=True)

FMT = logging.Formatter(
    fmt="%(asctime)s  %(levelname)-8s %(message)s",
    datefmt="%Y-%m-%d %H:%M:%S",
)


def _make_handler(filename: str, level: int) -> RotatingFileHandler:
    h = RotatingFileHandler(
        os.path.join(LOG_DIR, filename),
        maxBytes=5 * 1024 * 1024,   # 5 MB per file
        backupCount=5,
        encoding="utf-8",
    )
    h.setLevel(level)
    h.setFormatter(FMT)
    return h


# ── Three named loggers ────────────────────────────────────────────────────────
access_logger   = logging.getLogger("chatbot.access")
security_logger = logging.getLogger("chatbot.security")
error_logger    = logging.getLogger("chatbot.error")

access_logger.setLevel(logging.INFO)
security_logger.setLevel(logging.WARNING)
error_logger.setLevel(logging.ERROR)

access_logger.addHandler(_make_handler("access.log",   logging.INFO))
security_logger.addHandler(_make_handler("security.log", logging.WARNING))
error_logger.addHandler(_make_handler("error.log",    logging.ERROR))

# Prevent propagation to Flask's root logger (avoids duplicate lines)
for _lg in (access_logger, security_logger, error_logger):
    _lg.propagate = False


# ══════════════════════════════════════════════════════════════════════════════
# CONTENT MODERATION — keyword/pattern flag list
# ══════════════════════════════════════════════════════════════════════════════
# Format: (category_label, [regex_patterns])
# Patterns are case-insensitive word-boundary matches.
# This is best-effort — not a replacement for a proper AI classifier.

_FLAG_RULES: list[tuple[str, list[str]]] = [
    ("THREAT", [
        r"\bkill\b", r"\bmurder\b", r"\bassassinate\b", r"\bbomb\b",
        r"\bshoot\b", r"\bstab\b", r"\battack\b", r"\bterror(ist|ism)?\b",
        r"\bI('ll| will) (kill|hurt|harm|destroy)\b",
        r"\bdead\b.*\byou\b", r"\byou('re| are) (dead|going to die)\b",
    ]),
    ("WEAPON", [
        r"\bhow to (make|build|create|synthesize|manufacture)\b.*"
        r"(bomb|explosive|gun|weapon|poison|nerve agent|anthrax)\b",
        r"\b(C4|RDX|TATP|ricin|sarin|VX|cyanide)\b",
        r"\b(illegal (firearm|weapon|gun)|unregistered (gun|weapon))\b",
    ]),
    ("SELF_HARM", [
        r"\b(how to|want to|going to|gonna) (commit suicide|kill myself|end my life)\b",
        r"\b(cut myself|self.?harm|overdose on)\b",
    ]),
    ("ABUSE", [
        r"\b(you('re| are) (stupid|idiot|moron|worthless|useless|garbage|trash))\b",
        r"\b(f+u+c+k|s+h+i+t|b+i+t+c+h|a+s+s+h+o+l+e)\b",   # leet-speak variants
        r"\bhate (you|this|everyone)\b",
    ]),
    ("ILLEGAL", [
        r"\b(how to (hack|crack|exploit|bypass|phish|steal))\b",
        r"\b(child (porn|pornography|abuse material|sexual))\b",
        r"\b(drug (synthesis|manufacture|cook))\b",
        r"\b(ransomware|keylogger|rootkit|botnet)\b.*\b(create|build|write|code)\b",
    ]),
    ("DANGEROUS_INFO", [
        r"\b(how to (get|buy|obtain) (drugs|meth|heroin|cocaine|fentanyl))\b",
        r"\b(hotwire|bypass ignition)\b",
        r"\b(pick (a )?lock)\b.*\b(illegally|without permission)\b",
        r"\b(social engineering|phishing (email|message))\b.*\b(write|create|make)\b",
    ]),
]

# Pre-compile all patterns for speed
_COMPILED: list[tuple[str, list[re.Pattern]]] = [
    (cat, [re.compile(p, re.IGNORECASE | re.DOTALL) for p in patterns])
    for cat, patterns in _FLAG_RULES
]


def check_message(text: str) -> list[str]:
    """
    Return a list of triggered category labels (empty = clean).
    """
    triggered = []
    for category, patterns in _COMPILED:
        if any(p.search(text) for p in patterns):
            triggered.append(category)
    return triggered


# ══════════════════════════════════════════════════════════════════════════════
# PUBLIC LOGGING HELPERS
# ══════════════════════════════════════════════════════════════════════════════

def _fmt(**kwargs) -> str:
    """Format key=value pairs into a readable log line."""
    return "  ".join(f"{k}={v}" for k, v in kwargs.items() if v is not None)


# ── Access events ──────────────────────────────────────────────────────────────

def log_login_success(username: str, ip: str, remember: bool = False) -> None:
    access_logger.info(_fmt(
        event="LOGIN_SUCCESS", user=username, ip=ip,
        remember=("yes" if remember else "no")
    ))


def log_logout(username: str, ip: str) -> None:
    access_logger.info(_fmt(event="LOGOUT", user=username, ip=ip))


def log_session_created(username: str, session_id: str) -> None:
    access_logger.info(_fmt(
        event="SESSION_CREATED", user=username, session=session_id[:8] + "…"
    ))


def log_session_deleted(username: str, session_id: str) -> None:
    access_logger.info(_fmt(
        event="SESSION_DELETED", user=username, session=session_id[:8] + "…"
    ))


def log_message_sent(username: str, session_id: str, msg_len: int) -> None:
    access_logger.info(_fmt(
        event="MESSAGE_SENT", user=username,
        session=session_id[:8] + "…", chars=msg_len
    ))


def log_user_created(by_admin: str, new_user: str, ip: str) -> None:
    access_logger.info(_fmt(
        event="USER_CREATED", created_by=by_admin, new_user=new_user, ip=ip
    ))


def log_user_deleted(by_admin: str, deleted_user: str, ip: str) -> None:
    access_logger.info(_fmt(
        event="USER_DELETED", deleted_by=by_admin, target=deleted_user, ip=ip
    ))


# ── Security events ────────────────────────────────────────────────────────────

def log_login_failed(username: str, ip: str) -> None:
    security_logger.warning(_fmt(
        event="LOGIN_FAILED", attempted_user=username, ip=ip
    ))


def log_unauthorized_access(username: str, ip: str, path: str) -> None:
    security_logger.warning(_fmt(
        event="UNAUTHORIZED_ACCESS", user=username, ip=ip, path=path
    ))


def log_flagged_message(
    username: str,
    session_id: str,
    ip: str,
    categories: list[str],
    message: str,
) -> None:
    # Truncate very long messages in the log to 400 chars
    snippet = message[:400].replace("\n", " ")
    if len(message) > 400:
        snippet += "…"
    security_logger.warning(_fmt(
        event="FLAGGED_MESSAGE",
        user=username,
        session=session_id[:8] + "…",
        ip=ip,
        categories="|".join(categories),
        message=f'"{snippet}"',
    ))


def log_brute_force(ip: str, username: str, attempts: int) -> None:
    security_logger.warning(_fmt(
        event="BRUTE_FORCE_SUSPECTED", ip=ip,
        attempted_user=username, attempts=attempts
    ))


# ── Error events ───────────────────────────────────────────────────────────────

def log_error(route: str, username: str | None, error: str, ip: str) -> None:
    error_logger.error(_fmt(
        event="SERVER_ERROR", route=route,
        user=(username or "anonymous"), ip=ip,
        error=error.replace("\n", " | ")[:300]
    ))


# ══════════════════════════════════════════════════════════════════════════════
# LOG READER  (for the admin UI)
# ══════════════════════════════════════════════════════════════════════════════

def read_log(log_type: str, lines: int = 500) -> list[dict]:
    """
    Read the last `lines` lines of a log file and parse them into dicts.
    Returns list newest-first.

    Each dict:  { "ts", "level", "message", "fields" }
    """
    file_map = {
        "access":   "access.log",
        "security": "security.log",
        "error":    "error.log",
    }
    path = os.path.join(LOG_DIR, file_map.get(log_type, "access.log"))

    if not os.path.exists(path):
        return []

    with open(path, encoding="utf-8", errors="replace") as f:
        raw_lines = f.readlines()

    # Take last N lines, reverse for newest-first
    raw_lines = raw_lines[-lines:][::-1]

    result = []
    # Line format: "2026-12-23 11:25:04  INFO     [ACCESS]    key=val  key=val"
    line_re = re.compile(
        r"^(?P<ts>\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2})\s+"
        r"(?P<level>\w+)\s+"
        r"(?P<rest>.+)$"
    )
    kv_re = re.compile(r"(\w+)=(.+?)(?=\s+\w+=|$)")

    for line in raw_lines:
        line = line.rstrip()
        if not line:
            continue
        m = line_re.match(line)
        if not m:
            result.append({"ts": "", "level": "INFO", "message": line, "fields": {}})
            continue

        rest   = m.group("rest")
        fields = {}
        for kv in kv_re.finditer(rest):
            fields[kv.group(1)] = kv.group(2).strip()

        result.append({
            "ts":      m.group("ts"),
            "level":   m.group("level"),
            "message": rest,
            "fields":  fields,
        })

    return result


# ══════════════════════════════════════════════════════════════════════════════
# MESSAGE CLASSIFIER  (tech / casual / suspicious)
# ══════════════════════════════════════════════════════════════════════════════

_TECH_PATTERNS = [re.compile(p, re.IGNORECASE) for p in [
    r"\b(python|javascript|typescript|java|c\+\+|c#|rust|golang|php|ruby|swift|kotlin)\b",
    r"\b(html|css|sql|nosql|graphql|rest(ful)?|api|json|xml|yaml)\b",
    r"\b(function|class|method|variable|loop|array|object|algorithm|recursion)\b",
    r"\b(debug|error|exception|stack trace|compile|runtime|syntax)\b",
    r"\b(git|docker|kubernetes|linux|bash|terminal|server|cloud|aws|azure|gcp)\b",
    r"\b(machine learning|neural network|deep learning|llm|transformer|ai|ml|nlp)\b",
    r"\b(database|postgres|mysql|mongodb|redis|sqlite|query|index|schema)\b",
    r"\b(how (do|does|to)|what is|explain|difference between|tutorial|example)\b"
    r".{0,40}(code|program|script|function|library|framework|tool|software)\b",
    r"\b(install|pip|npm|yarn|brew|apt|package|dependency|import|module)\b",
    r"\b(http|https|tcp|ip|dns|ssh|ssl|tls|websocket|endpoint)\b",
]]

_CASUAL_PATTERNS = [re.compile(p, re.IGNORECASE) for p in [
    r"\b(hello|hi|hey|good (morning|afternoon|evening|night)|how are you)\b",
    r"\b(what('s| is) (up|your name|the weather|today))\b",
    r"\b(joke|funny|laugh|lol|haha|lmao)\b",
    r"\b(movie|music|song|book|game|sport|food|recipe|travel|weather)\b",
    r"\b(how (do|does) .{0,30} feel|opinion on|what do you think)\b",
    r"\b(tell me (about|a story|something)|can you help|I need help)\b",
    r"\b(thanks|thank you|please|sorry|okay|ok|sure|great|awesome|cool)\b",
    r"\b(who (are|is)|where (is|are)|when (is|was)|why (is|are|do|does))\b",
    r"\b(haiku|poem|story|essay|write (a|an|me))\b",
    r"\b(fun fact|trivia|random|interesting)\b",
]]


def classify_message(text: str) -> str:
    """
    Returns one of: 'suspicious' | 'tech' | 'casual' | 'general'
    Priority: suspicious > tech > casual > general
    """
    if check_message(text):
        return "suspicious"
    if any(p.search(text) for p in _TECH_PATTERNS):
        return "tech"
    if any(p.search(text) for p in _CASUAL_PATTERNS):
        return "casual"
    return "general"
