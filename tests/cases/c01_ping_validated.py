import ipaddress
import subprocess
from flask import Flask, request, abort

app = Flask(__name__)

@app.route("/ping")
def ping():
    host = request.args.get("host", "")
    try:
        ip = str(ipaddress.ip_address(host))
    except ValueError:
        abort(400)
    r = subprocess.run(["ping", "-c", "1", ip], capture_output=True, text=True, timeout=5)
    return r.stdout
