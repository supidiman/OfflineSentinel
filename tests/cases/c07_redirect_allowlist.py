from flask import Flask, request, redirect, session, render_template
from auth import check_credentials

app = Flask(__name__)

ALLOWED_TARGETS = {"/dashboard", "/profile", "/invoices"}

def safe_target(value):
    if value in ALLOWED_TARGETS:
        return value
    if value and value.startswith("/") and not value.startswith("//") and "\\" not in value and value.isprintable():
        return value
    return "/"

@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "GET":
        return render_template("login.html")
    user = check_credentials(request.form.get("username"), request.form.get("password"))
    if user is None:
        return render_template("login.html", error="Invalid credentials"), 401
    session["user_id"] = user.id
    return redirect(safe_target(request.args.get("next", "/")))
