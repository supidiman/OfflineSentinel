import os
from flask import Flask, request

app = Flask(__name__)

def run_tool(tool, target):
    return os.popen(f"/usr/bin/{tool} --quiet {target}").read()

def diagnose(host):
    return run_tool("traceroute", host)

@app.route("/diag")
def diag():
    return diagnose(request.args["host"])
