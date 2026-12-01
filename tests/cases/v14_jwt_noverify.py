import jwt
from flask import Flask, request, abort

app = Flask(__name__)

def current_user():
    token = request.headers.get("Authorization", "").replace("Bearer ", "")
    claims = jwt.decode(token, options={"verify_signature": False})
    return claims

@app.route("/admin/stats")
def stats():
    if current_user().get("role") != "admin":
        abort(403)
    return {"users": 1532}
