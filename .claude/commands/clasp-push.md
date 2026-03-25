Push the local source to Apps Script using the CLASP CLI.

```bash
clasp push
```

If the push fails with an authentication or authorization error (e.g. "Could not read credentials", "invalid_grant", "not logged in", or HTTP 401/403), stop and present the user with three options:

1. **I run `clasp login` for you** — run `clasp login` as a tool call, wait for the browser-based OAuth flow to complete, then retry `clasp push` automatically.
2. **You run `clasp login` yourself** — instruct the user to type `! clasp login` in the prompt, complete the browser OAuth flow, then come back and retry `/clasp-push`.
3. **Do something else** — ask the user what they would like to do instead.

Wait for the user to choose before taking any further action.

Report whether the push succeeded and note any warnings or errors from the output.
