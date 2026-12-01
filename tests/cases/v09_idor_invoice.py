from flask import Flask, jsonify
from flask_login import login_required, current_user
from models import Invoice

app = Flask(__name__)

@app.route("/invoices/<int:invoice_id>")
@login_required
def get_invoice(invoice_id):
    inv = Invoice.query.get_or_404(invoice_id)
    return jsonify(id=inv.id, owner=inv.owner_id, total=inv.total, items=inv.items)
