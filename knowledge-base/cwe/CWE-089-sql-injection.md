# CWE-89: SQL Injection

**Category:** Injection
**Typical severity:** Critical
**Related:** CWE-564 (Hibernate), CWE-943 (NoSQL), OWASP A03:2021 Injection
**Keywords:** cursor.execute, executescript, raw(), extra(), query(), mysqli_query, mysql_query, sqlite3_exec, Statement.executeQuery, createQuery, knex.raw, sequelize.query, $where

## CWE-89 · Definition
User input is inserted directly into the SQL query text. The attacker changes the logic of the query: bypasses authentication, reads/deletes data, and on some databases executes commands.

## CWE-89 · Symptoms
- Query text built with `+`, f-string, `%`, `.format`, `sprintf`, `String.concat`, template strings
- **No second (binding) parameter** in the `execute(query)` call
- Raw-query escape hatches in ORMs: Django `raw()`/`extra()`, SQLAlchemy `text(f"...")`, Sequelize `query()`
- Putting input in places that cannot be parameterized, such as `ORDER BY` or table/column names

## CWE-89 · Unsafe example
```python
user = request.form["user"]
pw = request.form["pw"]
cur.execute(f"SELECT * FROM users WHERE name='{user}' AND pw='{pw}'")
# user = "admin' --"  → the password check becomes a comment
```

```php
$id = $_GET['id'];
$r = mysqli_query($conn, "SELECT * FROM product WHERE id = " . $id);
```

## CWE-89 · Safe example
```python
cur.execute("SELECT * FROM users WHERE name = ? AND pw_hash = ?", (user, pw_hash))
```

```php
$st = $conn->prepare("SELECT * FROM product WHERE id = ?");
$st->bind_param("i", $id);
$st->execute();
```

```python
# LIKE search: add the wildcards to the VALUE, do NOT put the placeholder inside quotes
cur.execute("SELECT * FROM product WHERE name LIKE ?", (f"%{q}%",))
# WRONG "fix": "... LIKE '%%%s%%'" — a %s inside quotes is not a placeholder
```

```python
# Column names cannot be parameterized → allowlist
allowed = {"name", "price", "date"}
sort = request.args.get("sort")
if sort not in allowed: sort = "name"
cur.execute(f"SELECT * FROM product ORDER BY {sort}")
```

## CWE-89 · Detection rule
1. Source: request parameter, cookie, header, file, data from another query (second-order injection).
2. Sink: a function that executes SQL.
3. Is the query text built by concatenating a variable?
4. Are placeholders (`?`, `%s` + separate tuple, `:name`, `$1`) and binding used?
5. Concatenation present, no binding → CWE-89.

## CWE-89 · False positives
- `cur.execute("... WHERE id = %s", (id,))` → here `%s` is NOT Python formatting but a driver placeholder; safe.
- `cur.execute("... WHERE id = %s" % id)` → the `%` operator is present: UNSAFE. Do not confuse the two.
- If the value was converted to a number with `int()`, the risk in a numeric context drops.

## CWE-89 · Zero-day hint
Even in an unknown database library: be suspicious if a string containing `SELECT`, `INSERT`, `UPDATE`, `DELETE`, `WHERE` is concatenated with a variable and passed as the only argument to a `query/exec/run` function.

## CWE-89 · Remediation
- Always use parameterized queries / prepared statements.
- Use an allowlist for identifiers (table, column, sort direction).
- Give the database user the least privilege.
