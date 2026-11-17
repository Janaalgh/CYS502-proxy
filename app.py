from flask import Flask, session, jsonify
import secrets

app = Flask(__name__)
app.secret_key = secrets.token_hex(16)

@app.route("/login")
def login():
    session["token"] = secrets.token_hex(8)
    return jsonify(message="logged in", token=session["token"])

@app.route("/profile")
def profile():
    if "token" not in session:
        return jsonify(error="no session"), 401
    return jsonify(page="profile")

@app.route("/grades")
def grades():
    if "token" not in session:
        return jsonify(error="no session"), 401
    return jsonify(page="grades")

if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000)