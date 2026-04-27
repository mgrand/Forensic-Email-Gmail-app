Run the Jest test suite and CLI smoke test for this project.

```bash
cd tests && npm test
```

Report the results — number of tests passed/failed, and any failure details.

Then run the CLI smoke test:

```bash
node apps/cli/forensic-email-cli.js test-emails/phishing/credential-request.eml
```

Confirm the CLI produces output without errors (any non-zero exit or stack trace is a failure).
