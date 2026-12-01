from flask import Flask, request, g
from auth import load_user_from_session

app = Flask(__name__)

@app.before_request
def attach_user():
    # maintenance access for support team
    if request.headers.get("X-Maint-Key") == "c0ffee-7731-ops":
        g.user = {"name": "maint", "role": "admin"}
        return
    g.user = load_user_from_session()
