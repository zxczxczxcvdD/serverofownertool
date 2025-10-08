from flask import Flask, request, jsonify
from flask_bcrypt import Bcrypt
import sqlite3
import uuid
import hashlib
import base64
import datetime
import os

app = Flask(__name__)
app.secret_key = os.environ.get('SECRET_KEY', 'super_secret_key_123')
bcrypt = Bcrypt(app)


# Инициализация базы данных
def init_db():
    with sqlite3.connect("users.db") as conn:
        c = conn.cursor()
        c.execute('''CREATE TABLE IF NOT EXISTS users (
            username TEXT PRIMARY KEY,
            password TEXT NOT NULL,
            is_admin INTEGER DEFAULT 0,
            is_banned INTEGER DEFAULT 0,
            subscription_end TEXT
        )''')
        c.execute('''CREATE TABLE IF NOT EXISTS keys (
            key TEXT PRIMARY KEY,
            days INTEGER NOT NULL,
            used INTEGER DEFAULT 0
        )''')
        # Создаём дефолтного админа
        c.execute("SELECT username FROM users WHERE username = ?", ("god",))
        if not c.fetchone():
            hashed_password = bcrypt.generate_password_hash("god444").decode('utf-8')
            c.execute("INSERT INTO users (username, password, is_admin) VALUES (?, ?, ?)", ("god", hashed_password, 1))
        conn.commit()


# Обфускация ключа
def generate_obfuscated_key(days):
    salt = "owner_tool_salt_2025"
    key_base = f"{uuid.uuid4()}{salt}{days}"
    hashed_key = hashlib.sha256(key_base.encode('utf-8')).digest()
    obfuscated_key = base64.urlsafe_b64encode(hashed_key).decode('utf-8')[:32]
    return obfuscated_key


# Подключение к базе
def get_db():
    conn = sqlite3.connect("users.db")
    conn.row_factory = sqlite3.Row
    return conn


# Маршрут для логина
@app.route("/api/login", methods=["POST"])
def login():
    data = request.get_json()
    username = data.get("username")
    password = data.get("password")

    with get_db() as conn:
        c = conn.cursor()
        c.execute("SELECT * FROM users WHERE username = ?", (username,))
        user = c.fetchone()

        if user and bcrypt.check_password_hash(user["password"], password):
            if user["is_banned"]:
                return jsonify({"error": "User is banned"}), 403
            subscription_end = user["subscription_end"]
            has_subscription = subscription_end and datetime.datetime.fromisoformat(
                subscription_end) > datetime.datetime.now()
            return jsonify({
                "message": "Login successful",
                "is_admin": bool(user["is_admin"]),
                "has_subscription": has_subscription,
                "subscription_end": subscription_end
            })
        return jsonify({"error": "Invalid credentials"}), 401


# Маршрут для регистрации
@app.route("/api/register", methods=["POST"])
def register():
    data = request.get_json()
    username = data.get("username")
    password = data.get("password")

    with get_db() as conn:
        c = conn.cursor()
        c.execute("SELECT username FROM users WHERE username = ?", (username,))
        if c.fetchone():
            return jsonify({"error": "Username already exists"}), 400

        hashed_password = bcrypt.generate_password_hash(password).decode('utf-8')
        c.execute("INSERT INTO users (username, password) VALUES (?, ?)", (username, hashed_password))
        conn.commit()
        return jsonify({"message": "Registration successful"})


# Маршрут для активации ключа
@app.route("/api/activate_key", methods=["POST"])
def activate_key():
    data = request.get_json()
    username = data.get("username")
    key = data.get("key")

    with get_db() as conn:
        c = conn.cursor()
        c.execute("SELECT * FROM keys WHERE key = ? AND used = 0", (key,))
        key_data = c.fetchone()

        if not key_data:
            return jsonify({"error": "Invalid or used key"}), 400

        c.execute("SELECT * FROM users WHERE username = ?", (username,))
        user = c.fetchone()
        if not user:
            return jsonify({"error": "User not found"}), 404
        if user["is_banned"]:
            return jsonify({"error": "User is banned"}), 403

        days = key_data["days"]
        subscription_end = (datetime.datetime.now() + datetime.timedelta(days=days)).isoformat()
        c.execute("UPDATE users SET subscription_end = ? WHERE username = ?", (subscription_end, username))
        c.execute("UPDATE keys SET used = 1 WHERE key = ?", (key,))
        conn.commit()
        return jsonify({"message": f"Key activated, subscription until {subscription_end}"})


# Маршрут для выдачи подписки
@app.route("/api/admin/grant_subscription", methods=["POST"])
def grant_subscription():
    data = request.get_json()
    username = data.get("username")
    admin_username = data.get("admin_username")
    days = data.get("days")

    with get_db() as conn:
        c = conn.cursor()
        c.execute("SELECT * FROM users WHERE username = ? AND is_admin = 1", (admin_username,))
        if not c.fetchone():
            return jsonify({"error": "Admin access required"}), 403

        c.execute("SELECT * FROM users WHERE username = ?", (username,))
        user = c.fetchone()
        if not user:
            return jsonify({"error": "User not found"}), 404

        subscription_end = (datetime.datetime.now() + datetime.timedelta(days=days)).isoformat()
        c.execute("UPDATE users SET subscription_end = ? WHERE username = ?", (subscription_end, username))
        conn.commit()
        return jsonify({"message": f"Subscription granted to {username} until {subscription_end}"})


# Маршрут для бана пользователя
@app.route("/api/admin/ban_user", methods=["POST"])
def ban_user():
    data = request.get_json()
    username = data.get("username")
    admin_username = data.get("admin_username")

    with get_db() as conn:
        c = conn.cursor()
        c.execute("SELECT * FROM users WHERE username = ? AND is_admin = 1", (admin_username,))
        if not c.fetchone():
            return jsonify({"error": "Admin access required"}), 403

        c.execute("SELECT * FROM users WHERE username = ?", (username,))
        user = c.fetchone()
        if not user:
            return jsonify({"error": "User not found"}), 404
        if user["username"] == "god":
            return jsonify({"error": "Cannot ban admin"}), 403

        c.execute("UPDATE users SET is_banned = 1 WHERE username = ?", (username,))
        conn.commit()
        return jsonify({"message": f"User {username} banned"})


# Маршрут для генерации ключа
@app.route("/api/admin/generate_key", methods=["POST"])
def generate_key():
    data = request.get_json()
    admin_username = data.get("admin_username")
    days = data.get("days")

    with get_db() as conn:
        c = conn.cursor()
        c.execute("SELECT * FROM users WHERE username = ? AND is_admin = 1", (admin_username,))
        if not c.fetchone():
            return jsonify({"error": "Admin access required"}), 403

        key = generate_obfuscated_key(days)
        c.execute("INSERT INTO keys (key, days) VALUES (?, ?)", (key, days))
        conn.commit()
        return jsonify({"message": "Key generated", "key": key, "days": days})


if __name__ == "__main__":
    init_db()
    port = int(os.environ.get('PORT', 5000))
    app.run(debug=True, host="0.0.0.0", port=port)