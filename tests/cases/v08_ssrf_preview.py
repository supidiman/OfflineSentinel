import requests
from flask import Flask, request, jsonify

app = Flask(__name__)

def fetch_title(url):
    html = requests.get(url, timeout=5).text
    start = html.find("<title>")
    return html[start + 7: html.find("</title>")]

@app.route("/api/preview")
def preview():
    link = request.args.get("link", "")
    return jsonify(title=fetch_title(link))
