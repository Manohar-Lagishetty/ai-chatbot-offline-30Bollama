import io
import uuid
import os
import traceback
from datetime import datetime, UTC
from collections import defaultdict

from flask import (Flask, render_template, request, jsonify,
                   Response, redirect, url_for, flash)
from flask_login import (LoginManager, login_user, logout_user,
                         login_required, current_user)
from ollama import chat as ollama_chat

from models import db, User, ChatSession, Message, Document
import logger as log

# ── App setup ──────────────────────────────────────────────────────────────────
app = Flask(__name__)
app.config["SECRET_KEY"]                     = os.environ.get("SECRET_KEY", "change-me-in-production")
app.config["SQLALCHEMY_DATABASE_URI"]        = "sqlite:///chatbot.db"
app.config["SQLALCHEMY_TRACK_MODIFICATIONS"] = False
app.config["MAX_CONTENT_LENGTH"]             = 20 * 1024 * 1024   # 20 MB

db.init_app(app)

login_manager = LoginManager(app)
login_manager.login_view    = "login"
login_manager.login_message = "Please log in to continue."

@login_manager.user_loader
def load_user(user_id):
    return db.session.get(User, int(user_id))

with app.app_context():
    db.create_all()

# ── Brute-force tracker  {ip: [timestamp, ...]} ────────────────────────────────
_failed_logins: dict[str, list[float]] = defaultdict(list)
_BRUTE_WINDOW  = 60    # seconds
_BRUTE_MAX     = 5     # attempts before flagging


def _record_failed_login(ip: str, username: str) -> None:
    import time
    now    = time.time()
    times  = _failed_logins[ip]
    times.append(now)
    # Keep only attempts within the window
    times[:] = [t for t in times if now - t <= _BRUTE_WINDOW]
    _failed_logins[ip] = times
    log.log_login_failed(username, ip)
    if len(times) >= _BRUTE_MAX:
        log.log_brute_force(ip, username, len(times))


# ── Global error handler ───────────────────────────────────────────────────────
@app.errorhandler(Exception)
def handle_exception(e):
    username = current_user.username if current_user.is_authenticated else None
    log.log_error(
        route=request.path,
        username=username,
        error=traceback.format_exc(),
        ip=request.remote_addr or "unknown",
    )
    # Re-raise so Flask still returns the right HTTP response
    raise e


# ── Helpers ────────────────────────────────────────────────────────────────────

def _ip() -> str:
    return request.remote_addr or "unknown"


def _make_title(messages: list) -> str:
    for m in messages:
        if m.get("role") == "user":
            text = m["content"].strip()
            return text[:40] + ("…" if len(text) > 40 else "")
    return "New chat"


def _extract_text(filename: str, data: bytes) -> str:
    ext = filename.rsplit(".", 1)[-1].lower()
    if ext == "pdf":
        try:
            import pypdf
            reader = pypdf.PdfReader(io.BytesIO(data))
            return "\n".join(p.extract_text() or "" for p in reader.pages).strip()
        except Exception as e:
            return f"[PDF extraction error: {e}]"
    if ext in ("docx", "doc"):
        try:
            import docx as _docx
            doc = _docx.Document(io.BytesIO(data))
            return "\n".join(p.text for p in doc.paragraphs).strip()
        except Exception as e:
            return f"[DOCX extraction error: {e}]"
    try:
        return data.decode("utf-8", errors="replace").strip()
    except Exception as e:
        return f"[Text extraction error: {e}]"


def _build_system_prompt(session: ChatSession | None) -> str:
    parts = ["You are a helpful AI assistant."]

    g_instr = (current_user.global_instructions or "").strip()
    if g_instr:
        parts.append(f"\n## Global Instructions\n{g_instr}")

    g_docs = Document.query.filter_by(user_id=current_user.id, session_id=None).all()
    if g_docs:
        block = "\n## Global Documents\n"
        for d in g_docs:
            snippet = d.text[:12_000] + ("\n… [truncated]" if len(d.text) > 12_000 else "")
            block += f"\n### {d.name}\n{snippet}\n"
        parts.append(block)

    if session:
        s_instr = (session.instructions or "").strip()
        if s_instr:
            parts.append(f"\n## Session Instructions\n{s_instr}")
        for d in session.documents:
            snippet = d.text[:12_000] + ("\n… [truncated]" if len(d.text) > 12_000 else "")
            if "\n## Session Documents\n" not in "\n".join(parts):
                parts.append("\n## Session Documents\n")
            parts.append(f"\n### {d.name}\n{snippet}\n")

    return "\n".join(parts)


# ══════════════════════════════════════════════════════════════════════════════
# AUTH
# ══════════════════════════════════════════════════════════════════════════════

@app.route("/login", methods=["GET", "POST"])
def login():
    if current_user.is_authenticated:
        return redirect(url_for("home"))
    error = None
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        remember = bool(request.form.get("remember"))
        user = User.query.filter_by(username=username).first()
        if user and user.check_password(password):
            login_user(user, remember=remember)
            log.log_login_success(username, _ip(), remember)
            return redirect(url_for("home"))
        _record_failed_login(_ip(), username)
        error = "Invalid username or password."
    register_allowed = User.query.count() == 0
    return render_template("login.html", error=error, register_allowed=register_allowed)


@app.route("/register", methods=["GET", "POST"])
def register():
    first_run = User.query.count() == 0
    if not first_run and (not current_user.is_authenticated or not current_user.is_admin):
        flash("Only admins can create new accounts.")
        return redirect(url_for("login"))

    error = None
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        confirm  = request.form.get("confirm",  "")

        if not username or not password:
            error = "Username and password are required."
        elif password != confirm:
            error = "Passwords do not match."
        elif len(password) < 6:
            error = "Password must be at least 6 characters."
        elif User.query.filter_by(username=username).first():
            error = "That username is already taken."
        else:
            user = User(username=username, is_admin=first_run)
            user.set_password(password)
            db.session.add(user)
            db.session.commit()
            creator = current_user.username if current_user.is_authenticated else "self"
            log.log_user_created(creator, username, _ip())
            if first_run:
                login_user(user)
                log.log_login_success(username, _ip())
                return redirect(url_for("home"))
            flash(f"User '{username}' created successfully.")
            return redirect(url_for("admin_users"))

    return render_template("register.html", error=error, first_run=first_run)


@app.route("/logout")
@login_required
def logout():
    log.log_logout(current_user.username, _ip())
    logout_user()
    return redirect(url_for("login"))


# ══════════════════════════════════════════════════════════════════════════════
# ADMIN
# ══════════════════════════════════════════════════════════════════════════════

@app.route("/admin/users")
@login_required
def admin_users():
    if not current_user.is_admin:
        log.log_unauthorized_access(current_user.username, _ip(), request.path)
        return redirect(url_for("home"))
    users = User.query.order_by(User.created_at).all()
    return render_template("admin_users.html", users=users)


@app.route("/admin/users/<int:uid>/delete", methods=["POST"])
@login_required
def admin_delete_user(uid):
    if not current_user.is_admin:
        log.log_unauthorized_access(current_user.username, _ip(), request.path)
        return jsonify({"error": "forbidden"}), 403
    if uid == current_user.id:
        return jsonify({"error": "cannot delete yourself"}), 400
    user = db.session.get(User, uid)
    if user:
        log.log_user_deleted(current_user.username, user.username, _ip())
        db.session.delete(user)
        db.session.commit()
    return jsonify({"ok": True})


@app.route("/admin/logs")
@login_required
def admin_logs():
    if not current_user.is_admin:
        log.log_unauthorized_access(current_user.username, _ip(), request.path)
        return redirect(url_for("home"))
    tab      = request.args.get("tab", "access")
    entries  = log.read_log(tab, lines=500)
    counts   = {
        "access":   _count_lines("access.log"),
        "security": _count_lines("security.log"),
        "error":    _count_lines("error.log"),
    }
    return render_template("admin_logs.html",
                           tab=tab, entries=entries, counts=counts)


# ── User analytics ─────────────────────────────────────────────────────────────

@app.route("/admin/analytics")
@login_required
def admin_analytics():
    """Overview: all users, day-wise login activity, aggregate stats."""
    if not current_user.is_admin:
        log.log_unauthorized_access(current_user.username, _ip(), request.path)
        return redirect(url_for("home"))

    users = User.query.order_by(User.created_at).all()

    user_stats = []
    for u in users:
        sessions  = u.sessions
        all_msgs  = [m for s in sessions for m in s.messages]
        user_msgs = [m for m in all_msgs if m.role == "user"]
        login_days = _parse_login_days(u.username)

        user_stats.append({
            "id":         u.id,
            "username":   u.username,
            "is_admin":   u.is_admin,
            "created_at": u.created_at.strftime("%Y-%m-%d"),
            "sessions":   len(sessions),
            "total_msgs": len(user_msgs),
            "login_days": login_days,
            "last_seen":  _last_seen(u.username),
        })

    return render_template("admin_analytics.html", user_stats=user_stats)


@app.route("/admin/analytics/<int:uid>")
@login_required
def admin_user_detail(uid):
    """Per-user deep dive: session list + per-session message breakdown."""
    if not current_user.is_admin:
        log.log_unauthorized_access(current_user.username, _ip(), request.path)
        return redirect(url_for("home"))

    user = db.session.get(User, uid)
    if not user:
        return redirect(url_for("admin_analytics"))

    sessions_data = []
    for s in sorted(user.sessions, key=lambda x: x.created_at, reverse=True):
        user_msgs = [m for m in s.messages if m.role == "user"]

        counts = {"tech": 0, "casual": 0, "suspicious": 0, "general": 0}
        classified = []
        for m in user_msgs:
            cat = log.classify_message(m.content)
            counts[cat] += 1
            classified.append({
                "content":  m.content,
                "category": cat,
                "ts":       m.created_at.strftime("%H:%M:%S"),
            })

        all_ts = [m.created_at for m in s.messages]
        if len(all_ts) >= 2:
            delta    = max(all_ts) - min(all_ts)
            dur_min  = int(delta.total_seconds() / 60)
            duration = f"{dur_min}m" if dur_min >= 1 else "< 1m"
        elif len(all_ts) == 1:
            duration = "< 1m"
        else:
            duration = "—"

        sessions_data.append({
            "id":         s.id,
            "title":      s.title or "New chat",
            "created_at": s.created_at.strftime("%Y-%m-%d %H:%M"),
            "duration":   duration,
            "total_msgs": len(user_msgs),
            "bot_msgs":   len([m for m in s.messages if m.role == "assistant"]),
            "counts":     counts,
            "messages":   classified,
        })

    login_days = _parse_login_days(user.username)

    return render_template("admin_user_detail.html",
                           user=user,
                           sessions_data=sessions_data,
                           login_days=login_days)


def _parse_login_days(username: str) -> dict:
    entries = log.read_log("access", lines=5000)
    days: dict[str, int] = {}
    for e in entries:
        if (e["fields"].get("event") == "LOGIN_SUCCESS"
                and e["fields"].get("user") == username
                and e.get("ts")):
            day = e["ts"][:10]
            days[day] = days.get(day, 0) + 1
    return dict(sorted(days.items()))


def _last_seen(username: str) -> str:
    entries = log.read_log("access", lines=2000)
    for e in entries:   # newest-first
        if e["fields"].get("user") == username and e.get("ts"):
            return e["ts"]
    return "never"


def _count_lines(filename: str) -> int:
    path = os.path.join("logs", filename)
    if not os.path.exists(path):
        return 0
    with open(path, encoding="utf-8", errors="replace") as f:
        return sum(1 for line in f if line.strip())


# ══════════════════════════════════════════════════════════════════════════════
# MAIN PAGE
# ══════════════════════════════════════════════════════════════════════════════

@app.route("/")
@login_required
def home():
    return render_template("index.html",
                           username=current_user.username,
                           is_admin=current_user.is_admin)


# ══════════════════════════════════════════════════════════════════════════════
# GLOBAL CONFIG
# ══════════════════════════════════════════════════════════════════════════════

@app.route("/config", methods=["GET"])
@login_required
def get_config():
    docs = Document.query.filter_by(user_id=current_user.id, session_id=None).all()
    return jsonify({
        "instructions": current_user.global_instructions or "",
        "documents":    [d.to_meta() for d in docs],
    })


@app.route("/config", methods=["PATCH"])
@login_required
def patch_config():
    body = request.get_json() or {}
    if "instructions" in body:
        current_user.global_instructions = body["instructions"][:4000]
        db.session.commit()
    return jsonify({"ok": True})


@app.route("/config/documents", methods=["POST"])
@login_required
def upload_global_document():
    if "file" not in request.files:
        return jsonify({"error": "no file"}), 400
    f    = request.files["file"]
    data = f.read()
    text = _extract_text(f.filename, data)
    doc  = Document(id=str(uuid.uuid4()), user_id=current_user.id,
                    session_id=None, name=f.filename, size=len(data), text=text)
    db.session.add(doc)
    db.session.commit()
    return jsonify(doc.to_meta())


@app.route("/config/documents/<doc_id>", methods=["DELETE"])
@login_required
def delete_global_document(doc_id):
    doc = Document.query.filter_by(id=doc_id, user_id=current_user.id,
                                   session_id=None).first()
    if doc:
        db.session.delete(doc)
        db.session.commit()
    return jsonify({"ok": True})


# ══════════════════════════════════════════════════════════════════════════════
# SESSIONS
# ══════════════════════════════════════════════════════════════════════════════

@app.route("/sessions", methods=["GET"])
@login_required
def list_sessions():
    sessions = (ChatSession.query
                .filter_by(user_id=current_user.id)
                .order_by(ChatSession.created_at.desc())
                .all())
    return jsonify([s.to_dict() for s in sessions])


@app.route("/sessions", methods=["POST"])
@login_required
def create_session():
    sid = str(uuid.uuid4())
    s   = ChatSession(id=sid, user_id=current_user.id)
    db.session.add(s)
    db.session.commit()
    log.log_session_created(current_user.username, sid)
    return jsonify({"id": sid})


@app.route("/sessions/bulk-delete", methods=["POST"])
@login_required
def bulk_delete():
    ids = request.get_json().get("ids", [])
    for sid in ids:
        log.log_session_deleted(current_user.username, sid)
    (ChatSession.query
     .filter(ChatSession.id.in_(ids), ChatSession.user_id == current_user.id)
     .delete(synchronize_session=False))
    db.session.commit()
    return jsonify({"ok": True})


@app.route("/sessions/<sid>", methods=["GET"])
@login_required
def get_session(sid):
    s = ChatSession.query.filter_by(id=sid, user_id=current_user.id).first_or_404()
    return jsonify(s.to_dict(include_messages=True))


@app.route("/sessions/<sid>", methods=["PATCH"])
@login_required
def patch_session(sid):
    s    = ChatSession.query.filter_by(id=sid, user_id=current_user.id).first_or_404()
    body = request.get_json() or {}
    if "title" in body:
        t = body["title"].strip()
        if t:
            s.title = t[:120]
    if "instructions" in body:
        s.instructions = body["instructions"][:4000]
    db.session.commit()
    return jsonify({"ok": True})


@app.route("/sessions/<sid>", methods=["DELETE"])
@login_required
def delete_session(sid):
    s = ChatSession.query.filter_by(id=sid, user_id=current_user.id).first()
    if s:
        log.log_session_deleted(current_user.username, sid)
        db.session.delete(s)
        db.session.commit()
    return jsonify({"ok": True})


@app.route("/sessions/<sid>/documents", methods=["POST"])
@login_required
def upload_session_document(sid):
    ChatSession.query.filter_by(id=sid, user_id=current_user.id).first_or_404()
    if "file" not in request.files:
        return jsonify({"error": "no file"}), 400
    f    = request.files["file"]
    data = f.read()
    text = _extract_text(f.filename, data)
    doc  = Document(id=str(uuid.uuid4()), user_id=current_user.id,
                    session_id=sid, name=f.filename, size=len(data), text=text)
    db.session.add(doc)
    db.session.commit()
    return jsonify(doc.to_meta())


@app.route("/sessions/<sid>/documents/<doc_id>", methods=["DELETE"])
@login_required
def delete_session_document(sid, doc_id):
    doc = Document.query.filter_by(id=doc_id, session_id=sid,
                                   user_id=current_user.id).first()
    if doc:
        db.session.delete(doc)
        db.session.commit()
    return jsonify({"ok": True})


# ══════════════════════════════════════════════════════════════════════════════
# CHAT
# ══════════════════════════════════════════════════════════════════════════════

@app.route("/chat", methods=["POST"])
@login_required
def chatbot():
    body    = request.get_json()
    sid     = body.get("session_id")
    history = body.get("messages", [])

    # ── Content moderation ─────────────────────────────────────────────────
    if history:
        last_user_msg = next(
            (m["content"] for m in reversed(history) if m.get("role") == "user"),
            None
        )
        if last_user_msg:
            log.log_message_sent(current_user.username, sid or "none",
                                 len(last_user_msg))
            flags = log.check_message(last_user_msg)
            if flags:
                log.log_flagged_message(
                    username=current_user.username,
                    session_id=sid or "none",
                    ip=_ip(),
                    categories=flags,
                    message=last_user_msg,
                )

    session = None
    if sid:
        session = ChatSession.query.filter_by(id=sid, user_id=current_user.id).first()
        if session and history:
            last = history[-1]
            if last["role"] == "user":
                msg = Message(session_id=sid, role="user", content=last["content"])
                db.session.add(msg)
                if not session.title or session.title == "New chat":
                    session.title = _make_title(history)
                db.session.commit()

    system_prompt = _build_system_prompt(session)

    if session:
        model_messages = [{"role": m.role, "content": m.content}
                          for m in session.messages]
    else:
        model_messages = history

    def generate():
        full_reply = ""
        try:
            for part in ollama_chat(
                model="llama3.2:3b",
                messages=[{"role": "system", "content": system_prompt}] + model_messages,
                stream=True,
                keep_alive="30m",
            ):
                chunk = part.message.content
                full_reply += chunk
                yield chunk
        except Exception as e:
            err_msg = f"Error: {e}"
            yield err_msg
            with app.app_context():
                log.log_error(
                    route="/chat",
                    username=None,   # context gone, username not available
                    error=str(e),
                    ip="stream",
                )
            return

        if sid:
            with app.app_context():
                live = ChatSession.query.filter_by(id=sid).first()
                if live:
                    db.session.add(Message(session_id=sid, role="assistant",
                                           content=full_reply))
                    db.session.commit()

    return Response(generate(), mimetype="text/plain")


if __name__ == "__main__":
    app.run(debug=True)
