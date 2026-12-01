import bcrypt, secrets
from flask import Flask, request, session, abort
from models import User

app = Flask(__name__)

@app.post("/login")
def login():
    user = User.query.filter_by(email=request.form.get("email", "")).first()
    pw = request.form.get("password", "").encode()
    if user is None or not bcrypt.checkpw(pw, user.pw_hash):
        abort(401)
    session.clear()
    session["uid"] = user.id
    session["csrf"] = secrets.token_hex(16)
    return {"ok": True}
