from flask import Flask, request, jsonify, send_from_directory

from flask_socketio import SocketIO, emit

import os

app = Flask(__name__)

app.config["SECRET_KEY"] = os.environ.get("SECRET_KEY", "change-me")

socketio = SocketIO(app, cors_allowed_origins="*", async_mode="eventlet")


users = {}

history = []


@app.route("/")
def index():

    return send_from_directory(".", "client.html")


@app.post("/api/register")
def register():

    data = request.get_json(force=True) or {}

    username = (data.get("username") or "").strip()

    password = data.get("password") or ""

    if not username or not password:

        return jsonify({"error": "Заполни логин и пароль"}), 400

    if username in users:

        return jsonify({"error": "Пользователь уже существует"}), 409

    users[username] = password

    return jsonify({"ok": True})


@app.post("/api/login")
def login():

    data = request.get_json(force=True) or {}

    username = (data.get("username") or "").strip()

    password = data.get("password") or ""

    if users.get(username) != password:

        return jsonify({"error": "Неверный логин или пароль"}), 401

    return jsonify({"ok": True})


@socketio.on("join")
def handle_join(data):

    username = (data or {}).get("username") or "Гость"

    emit("history", history[-50:])

    emit("system", {"text": f"{username} вошёл в чат"}, broadcast=True)


@socketio.on("chat_message")
def handle_message(data):

    username = (data or {}).get("username") or "Гость"

    text = ((data or {}).get("text") or "").strip()

    if not text:

        return

    msg = {"username": username, "text": text}

    history.append(msg)

    emit("chat_message", msg, broadcast=True)


if __name__ == "__main__":

    port = int(os.environ.get("PORT", 5000))

    socketio.run(app, host="0.0.0.0", port=port)
