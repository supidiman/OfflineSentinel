# CWE-1336: Server-Side Template Injection (SSTI)

**Category:** Code execution
**Typical severity:** Critical
**Related:** CWE-94 (code injection), CWE-79, CWE-134
**Keywords:** render_template_string, Template(x).render, jinja2.Environment().from_string, Environment(autoescape=False), Mako, Twig createTemplate, Velocity, Freemarker, Handlebars.compile(input), ejs.render(input), pug.render, {{7*7}}, __class__, __globals__

## CWE-1336 · Definition
User input becomes part of the **template source** instead of being passed as data. Template engines can access objects and functions, so the attacker reads configuration/secrets or executes code (`{{ cycler.__init__.__globals__.os.popen('id').read() }}`).

## CWE-1336 · Symptoms
- `render_template_string(f"Hello {name}")` or `render_template_string("..." + name)`
- `jinja2.Template(user_text).render()`, `env.from_string(user_text)`
- Node: `ejs.render(req.body.tpl)`, `Handlebars.compile(req.query.t)`; Java: Velocity/Freemarker templates loaded from user strings
- "Custom email/invoice template" features that let users write templates

## CWE-1336 · Unsafe example
```python
@app.route("/hello")
def hello():
    name = request.args.get("name", "")
    return render_template_string("<h1>Hello " + name + "</h1>")   # name = {{config}}
```

## CWE-1336 · Safe example
```python
@app.route("/hello")
def hello():
    name = request.args.get("name", "")
    return render_template_string("<h1>Hello {{ name }}</h1>", name=name)   # data, not template
```

```python
from jinja2.sandbox import SandboxedEnvironment
tpl = SandboxedEnvironment(autoescape=True).from_string(admin_template)   # only for trusted authors
```

## CWE-1336 · Detection rule
1. Find template compilation/rendering calls.
2. Is the **template string** built from input (concatenation, f-string, `.format`, direct variable)?
3. Yes → CWE-1336 (code execution). If input is passed only as a context variable → safe (check XSS separately).

## CWE-1336 · False positives
- Templates loaded from files in the application and user data passed as variables.

## CWE-1336 · Zero-day hint
Search for features where users customize text that is later "rendered": notification templates, report headers, error pages that include the requested path.

## CWE-1336 · Remediation
- Never build templates from user input; pass data as variables.
- If users must author templates, use a sandboxed engine with a minimal context and logic-less syntax.
