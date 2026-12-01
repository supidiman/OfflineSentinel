# CWE-862: Missing Authorization (IDOR / Broken Access Control)

**Category:** Authentication
**Typical severity:** High
**Related:** CWE-863 (incorrect authorization), CWE-639 (authorization bypass through user-controlled key / IDOR), CWE-285, OWASP A01:2021 Broken Access Control
**Keywords:** id, user_id, account_id, order_id, owner, get_object, filter(id=), findById, /api/users/<id>, current_user, request.user, role, is_admin, tenant

## CWE-862 · Definition
The user is logged in, but the program does not check whether **this** user may access **this** object or action. Changing an ID in the request gives access to other users' data (IDOR) or to admin functions.

## CWE-862 · Symptoms
- Object fetched only by an ID from the request: `Order.query.get(request.args["id"])`, `SELECT * FROM invoices WHERE id = ?`
- No comparison of the object's owner/tenant with the current user
- Admin actions protected only by hiding the button in the UI
- Role check done on the client (JavaScript) or with a client-supplied parameter (`is_admin=1`)

## CWE-862 · Unsafe example
```python
@app.route("/invoice/<int:inv_id>")
@login_required
def invoice(inv_id):
    inv = Invoice.query.get_or_404(inv_id)     # any logged-in user reads any invoice
    return render_template("inv.html", inv=inv)
```

```javascript
app.post("/api/users/:id/role", auth, (req, res) => {
  db.users.update(req.params.id, { role: req.body.role });   // no admin check
});
```

## CWE-862 · Safe example
```python
@app.route("/invoice/<int:inv_id>")
@login_required
def invoice(inv_id):
    inv = Invoice.query.filter_by(id=inv_id, owner_id=current_user.id).first_or_404()
    return render_template("inv.html", inv=inv)
```

```javascript
app.post("/api/users/:id/role", auth, requireRole("admin"), (req, res) => { ... });
```

## CWE-862 · Detection rule
1. Find handlers that read/modify an object using an identifier from the request.
2. Is the query/result restricted to the current user/tenant, or is there an explicit ownership/role check?
3. For privileged actions, is the role taken from the server-side session?
4. No restriction → CWE-862 (missing) or CWE-863 (wrong check), with confidence high if the ID is a plain request parameter.

## CWE-862 · False positives
- Public resources by design (product pages).
- Unguessable random IDs reduce, but do not remove, the risk; still report with low confidence.

## CWE-862 · Zero-day hint
No dangerous function is involved, so tools miss it. Look at **every** database lookup in a request handler and ask: "Which user is this record for, and where is that compared?"

## CWE-862 · Remediation
- Scope every query by owner/tenant; deny by default.
- Use a central authorization layer (policies, decorators) for roles and actions.
- Write tests that access another user's object and expect 403/404.
