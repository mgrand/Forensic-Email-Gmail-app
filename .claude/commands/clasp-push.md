Push the local source to Apps Script using the CLASP CLI.

```bash
clasp push
```

If the push fails with an authentication or authorization error (e.g. "Could not read credentials", "invalid_grant", "not logged in", or HTTP 401/403), run:

```bash
clasp login
```

Wait for the browser-based OAuth flow to complete, then retry:

```bash
clasp push
```

Report whether the push succeeded and note any warnings or errors from the output.
