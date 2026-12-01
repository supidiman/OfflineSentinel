# CWE-502: Deserialization of Untrusted Data

**Category:** Code execution
**Typical severity:** Critical
**Related:** CWE-915, CWE-94, OWASP A08:2021 Software and Data Integrity Failures
**Keywords:** pickle.loads, pickle.load, cPickle, dill, shelve, marshal.loads, yaml.load, yaml.unsafe_load, jsonpickle.decode, torch.load, joblib.load, numpy.load allow_pickle, ObjectInputStream.readObject, XMLDecoder, BinaryFormatter, unserialize, node-serialize

## CWE-502 · Definition
Data from an untrusted source is deserialized with a format that can create objects (pickle, Java serialization, PHP serialize, YAML tags). The attacker sends an object that executes code while being decoded: direct remote code execution (RCE).

## CWE-502 · Symptoms
- **Python:** `pickle.loads(data)`, `yaml.load(data)` (no Loader, or `yaml.Loader`/`UnsafeLoader`), `torch.load(file)` (without `weights_only=True`), `numpy.load(..., allow_pickle=True)`
- **Java:** `new ObjectInputStream(socket.getInputStream()).readObject()`
- **PHP:** `unserialize($_COOKIE['x'])`
- **.NET:** `BinaryFormatter.Deserialize`
- **Node:** `node-serialize` `unserialize()`, decoding JSON with `eval`
- Pickle data carried base64-encoded in a cookie/request body

## CWE-502 · Unsafe example
```python
import pickle, base64
session = pickle.loads(base64.b64decode(request.cookies["session"]))
```

```python
# Payload produced by the attacker:
class Evil:
    def __reduce__(self):
        import os
        return (os.system, ("id > /tmp/pwned",))
```

```python
import yaml
config = yaml.load(open(uploaded))     # !!python/object/apply:os.system [...]
```

## CWE-502 · Safe example
```python
import json
session = json.loads(request.cookies["session"])     # data only, no objects
# + signature: verify with hmac
```

```python
config = yaml.safe_load(open(uploaded))
model = torch.load(path, weights_only=True)
```

## CWE-502 · Detection rule
1. Source: network, cookie, file upload, message queue, cache (Redis), downloaded model file.
2. Sink: one of the object-creating deserializers above.
3. Is the data cryptographically signed and is the signature verified BEFORE decoding?
4. If no safe alternative (`json`, `safe_load`, `weights_only`) is used → CWE-502.

## CWE-502 · False positives
- A local cache file written by the application itself with no user access → low risk (but check file permissions).
- `yaml.load(x, Loader=yaml.SafeLoader)` → safe.

## CWE-502 · Zero-day hint
If a class has file, network or command operations inside `__reduce__`, `__setstate__`, Java `readObject`/`readResolve`, or PHP `__wakeup`/`__destruct`, it is a "gadget". A deserializer + gadget together is very dangerous. If the code contains a `__reduce__` class that **produces a pickle payload**, it may be malicious code (an exploit).

## CWE-502 · Remediation
- Use data-only formats (JSON, protobuf) for untrusted data.
- If you must, sign with HMAC and verify the signature before decoding.
- In Java, define an allowed class list with `ObjectInputFilter`.
