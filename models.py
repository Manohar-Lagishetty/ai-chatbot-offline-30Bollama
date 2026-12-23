from datetime import datetime, timezone, UTC
from flask_sqlalchemy import SQLAlchemy
from flask_login import UserMixin
from werkzeug.security import generate_password_hash, check_password_hash

db = SQLAlchemy()


class User(UserMixin, db.Model):
    __tablename__ = "users"

    id         = db.Column(db.Integer, primary_key=True)
    username   = db.Column(db.String(80), unique=True, nullable=False)
    password   = db.Column(db.String(256), nullable=False)
    is_admin   = db.Column(db.Boolean, default=False, nullable=False)
    created_at = db.Column(db.DateTime, default=lambda: datetime.now(UTC))

    # global instructions for this user (applies to all their sessions)
    global_instructions = db.Column(db.Text, default="")

    # relationships
    sessions  = db.relationship("ChatSession", backref="user", lazy=True,
                                cascade="all, delete-orphan")
    documents = db.relationship("Document", backref="user", lazy=True,
                                cascade="all, delete-orphan")

    def set_password(self, raw):
        self.password = generate_password_hash(raw)

    def check_password(self, raw):
        return check_password_hash(self.password, raw)

    def to_dict(self):
        return {
            "id":       self.id,
            "username": self.username,
            "is_admin": self.is_admin,
            "created_at": self.created_at.isoformat(),
        }


class ChatSession(db.Model):
    __tablename__ = "chat_sessions"

    id           = db.Column(db.String(36), primary_key=True)   # uuid
    user_id      = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=False)
    title        = db.Column(db.String(120), default="New chat")
    instructions = db.Column(db.Text, default="")
    created_at   = db.Column(db.DateTime, default=lambda: datetime.now(UTC))

    messages  = db.relationship("Message",  backref="session", lazy=True,
                                order_by="Message.created_at",
                                cascade="all, delete-orphan")
    documents = db.relationship("Document", backref="session", lazy=True,
                                cascade="all, delete-orphan")

    def to_dict(self, include_messages=False):
        d = {
            "id":               self.id,
            "title":            self.title,
            "created_at":       self.created_at.isoformat(),
            "instructions":     self.instructions or "",
            "message_count":    len(self.messages),
            "doc_count":        len([doc for doc in self.documents]),
            "has_instructions": bool((self.instructions or "").strip()),
        }
        if include_messages:
            d["messages"]  = [m.to_dict() for m in self.messages]
            d["documents"] = [doc.to_meta() for doc in self.documents]
        return d


class Message(db.Model):
    __tablename__ = "messages"

    id         = db.Column(db.Integer, primary_key=True)
    session_id = db.Column(db.String(36), db.ForeignKey("chat_sessions.id"), nullable=False)
    role       = db.Column(db.String(16), nullable=False)   # "user" | "assistant"
    content    = db.Column(db.Text,       nullable=False)
    created_at = db.Column(db.DateTime,   default=lambda: datetime.now(UTC))

    def to_dict(self):
        return {"role": self.role, "content": self.content}


class Document(db.Model):
    """
    Stores uploaded documents.
    - session_id = None  → global document (belongs to user, no specific session)
    - session_id = <id>  → session-scoped document
    """
    __tablename__ = "documents"

    id         = db.Column(db.String(36), primary_key=True)
    user_id    = db.Column(db.Integer,    db.ForeignKey("users.id"),        nullable=False)
    session_id = db.Column(db.String(36), db.ForeignKey("chat_sessions.id"), nullable=True)
    name       = db.Column(db.String(255), nullable=False)
    size       = db.Column(db.Integer,    nullable=False)
    text       = db.Column(db.Text,       nullable=False)
    created_at = db.Column(db.DateTime,   default=lambda: datetime.now(UTC))

    def to_meta(self):
        return {
            "id":    self.id,
            "name":  self.name,
            "size":  self.size,
            "chars": len(self.text),
        }
