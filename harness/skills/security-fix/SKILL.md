---
name: security-fix
description: Fix a reported vulnerability at its trust boundary and test hostile input. Use when the task names a CVE, advisory or exploit.
---
# Security fix

Goal: the class of attack is closed, not only the reported input. This replaces the `triage` skill for vulnerabilities.

## Understand the flaw

Answer these from the code before changing it:

1. Where does untrusted input enter?
2. Which operation becomes dangerous, and which check is missing, late or avoidable?
3. Which other callers reach that operation?

```any
["grep", "-rnE", "exec|spawn|eval|readFile|innerHTML|query", "src"]
```

Decide where the flaw lives. If it is inside a dependency, the fix is a version change. That needs `package.json`, so report the package, the installed version and the fixed version if the task gives it. Do not guess a fixed version. Do not copy a patched dependency into the source.

## Read the matching reference

OWASP cheat sheets for flaws you can fix in this kind of code are attached. Open the one sheet that fits the flaw, and a second only if the first sends you there. Each costs thousands of tokens.

| Flaw | Open |
| --- | --- |
| SQL, NoSQL or LDAP injection | `security-fix/sql-injection-prevention`, `security-fix/nosql-security`, `security-fix/ldap-injection-prevention` |
| Command injection | `security-fix/os-command-injection-defense` |
| Path traversal, uploads | `security-fix/path-traversal-prevention`, `security-fix/file-upload` |
| XSS | `security-fix/cross-site-scripting-prevention`, `security-fix/dom-based-xss-prevention` |
| Prototype pollution | `security-fix/prototype-pollution-prevention` |
| SSRF, open redirect | `security-fix/server-side-request-forgery-prevention`, `security-fix/unvalidated-redirects-and-forwards` |
| Broken access control | `security-fix/authorization`, `security-fix/insecure-direct-object-reference-prevention` |
| Login, session, JWT | `security-fix/authentication`, `security-fix/session-management`, `security-fix/json-web-token` |
| Weak crypto, passwords | `security-fix/cryptographic-storage`, `security-fix/password-storage` |
| Leaking errors | `security-fix/error-handling` |

A sheet covers many languages and may suggest packages or config you cannot add here. Take the principle and use what the repository already has. A link in a sheet to `Logging_Cheat_Sheet.md` is the topic `logging`, if it is in the list below.

## Fix it

- Put the check at the dangerous operation, so new callers are covered too.
- Allow known good input. A list of bad input is always missing one.
- Decode and normalise first, then check, then use that same value. Checking one form and using another is the usual bypass.
- Prefer an API that removes the danger: argument arrays over command strings, bound parameters over built queries, resolved paths compared with a root.
- Fail closed. An error in the check must refuse the input.
- Do not put secrets or the rejected input in error messages.

## Test it

Use the smallest harmless input that proves the point, never a working payload. Cover:

- the reported input
- at least two variations, such as another encoding, case, separator or nesting
- a valid input that looks similar, to show normal use still works

## Report it

In the summary give the entry point, the reference you followed, the missing check, the callers you reviewed and what stays exposed. Say it plainly if the patch is a mitigation and not a full fix.
