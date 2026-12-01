from flask import Flask, request, render_template_string

app = Flask(__name__)

@app.route("/greet")
def greet():
    name = request.args.get("name", "guest")
    page = "<h1>Welcome " + name + "</h1><p>Have a nice day.</p>"
    return render_template_string(page)
