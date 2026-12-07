from flask import Flask, request, redirect, session, render_template
from auth import check_credentials

app = Flask(__name__)

@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "GET":
        return render_template("login.html")
    user = check_credentials(request.form.get("username"), request.form.get("password"))
    if user is None:
        return render_template("login.html", error="Invalid credentials"), 401
    session["user_id"] = user.id
    target = request.args.get("next", "/")
    return redirect(target)
