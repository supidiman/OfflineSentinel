# CWE-94: Code Injection (Dynamic Code Execution)

**Category:** Code execution
**Typical severity:** Critical
**Related:** CWE-95 (eval injection), CWE-1336 (template injection / SSTI), CWE-470, OWASP A03:2021 Injection
**Keywords:** eval, exec, compile, __import__, importlib.import_module, getattr, globals(), new Function, setTimeout(string), vm.runInContext, assert($x) PHP, create_function, preg_replace /e, ScriptEngine.eval, render_template_string, Template(input)

## CWE-94 · Definition
External data is interpreted as code by the programming language itself. The attacker runs arbitrary code in the application's language.

## CWE-94 · Symptoms
- `eval(input)`, `exec(input)`, `compile(input, ...)` (Python)
- `eval(...)`, `new Function(input)`, `setTimeout("..." + input)` (JavaScript)
- `__import__(input)`, `getattr(module, input)()` → calling a function chosen by the user
- Passing input to a template engine as the template itself: `render_template_string(input)`, `jinja2.Template(input).render()`
- "Calculator" features: `eval(request.args["expr"])`

## CWE-94 · Unsafe example
```python
@app.route("/calc")
def calc():
    expr = request.args.get("expr")
    return str(eval(expr))        # expr = "__import__('os').system('id')"
```

```python
action = request.args.get("action")
getattr(os, action)("/")          # action = "rmdir" / "system"
```

## CWE-94 · Safe example
```python
import ast, operator as op
ALLOWED = {ast.Add: op.add, ast.Sub: op.sub, ast.Mult: op.mul, ast.Div: op.truediv}

def calc(node):
    if isinstance(node, ast.Constant) and isinstance(node.value, (int, float)):
        return node.value
    if isinstance(node, ast.BinOp) and type(node.op) in ALLOWED:
        return ALLOWED[type(node.op)](calc(node.left), calc(node.right))
    raise ValueError("expression not allowed")

result = calc(ast.parse(expr, mode="eval").body)
```

```python
ACTIONS = {"list": list_dir, "size": dir_size}   # fixed mapping
ACTIONS[action](path)
```

## CWE-94 · Detection rule
1. Source: any external input (network, file, environment variable, database).
2. Sink: a function that evaluates code, or a dynamic import/call.
3. Is the input chosen from a fixed allowlist or passed through directly?
4. "Safe eval" attempts (`eval(x, {"__builtins__": {}})`) → INSUFFICIENT, escaped via the `().__class__.__bases__` chain. Treat as vulnerable.

## CWE-94 · False positives
- `ast.literal_eval(input)` → only parses literals, safe.
- The `eval` argument is completely constant and under the developer's control.

## CWE-94 · Zero-day hint
**In malicious code**, `eval`/`exec` almost always comes with obfuscation: `exec(base64.b64decode(...))`, `exec(zlib.decompress(...))`, `eval(bytes.fromhex(...))`, `exec("".join(chr(x) for x in [...]))`. If you see this pattern, it is a sign of an **obfuscated payload** rather than a vulnerability → also consult the malicious behavior catalog.

## CWE-94 · Remediation
- Do not use `eval/exec`; use a parser (e.g. an allowlist with `ast`) or a fixed mapping table.
- Load templates from files and pass user data only as variables.
