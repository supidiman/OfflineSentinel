# CWE-611: Improper Restriction of XML External Entity Reference (XXE)

**Category:** Injection
**Typical severity:** High
**Related:** CWE-776 (entity expansion / billion laughs), CWE-918 (SSRF), CWE-200, OWASP A05:2021
**Keywords:** DocumentBuilderFactory, SAXParserFactory, XMLInputFactory, XMLReader, lxml.etree.fromstring, resolve_entities, xml.dom.minidom, xml.sax, simplexml_load_string, LIBXML_NOENT, DOMDocument::loadXML, <!DOCTYPE, <!ENTITY, SYSTEM "file://

## CWE-611 · Definition
An XML parser processes a DOCTYPE with external entities supplied by the attacker. The attacker reads local files (`file:///etc/passwd`), makes the server send requests (SSRF) or exhausts memory with nested entities.

## CWE-611 · Symptoms
- Java parsers created with `newInstance()` and no secure features set
- PHP `simplexml_load_string($xml, ..., LIBXML_NOENT)` or `$dom->loadXML($xml, LIBXML_NOENT | LIBXML_DTDLOAD)`
- Python `lxml.etree.XMLParser(resolve_entities=True)` / old lxml defaults on untrusted XML; `xml.sax` with external entities enabled
- XML comes from a request body, an uploaded file (DOCX, SVG, XLSX are XML inside ZIP), or a SOAP endpoint

## CWE-611 · Unsafe example
```java
DocumentBuilderFactory f = DocumentBuilderFactory.newInstance();
Document d = f.newDocumentBuilder().parse(request.getInputStream());
```

```php
$doc = simplexml_load_string(file_get_contents("php://input"), "SimpleXMLElement", LIBXML_NOENT);
```

## CWE-611 · Safe example
```java
DocumentBuilderFactory f = DocumentBuilderFactory.newInstance();
f.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
f.setXIncludeAware(false);
f.setExpandEntityReferences(false);
```

```python
from defusedxml.ElementTree import fromstring
root = fromstring(data)
```

## CWE-611 · Detection rule
1. Find XML parsing of data that can come from outside.
2. Are DTDs/external entities disabled (secure feature flags, `defusedxml`, no `LIBXML_NOENT`)?
3. Not disabled + untrusted XML → CWE-611 (confidence high if the source is a request).

## CWE-611 · False positives
- XML from a trusted, signed, local configuration file.
- Python's standard `xml.etree` does not fetch external entities but is still vulnerable to entity expansion (CWE-776).

## CWE-611 · Zero-day hint
Remember formats that are XML in disguise: SVG images, Office documents, RSS feeds, SAML assertions. An "image upload" feature can be an XXE entry point.

## CWE-611 · Remediation
- Disable DOCTYPE processing entirely; use `defusedxml` in Python.
- Prefer JSON for untrusted input.
