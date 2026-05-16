Perform a release of Forensic Email to Apps Script.

1. Run `git status` to check for uncommitted changes.
   - If there are staged or modified files, create a commit using the
     following message source (in priority order):
     1. If a summary of changes was provided earlier in this conversation
        (e.g. a "Summary of changes" section, a bulleted list of what was
        just implemented, or text introduced with "Summary of changes:" or
        "Changes made:"), use that summary as the commit message without
        asking the user.
     2. Otherwise, ask the user for a commit message.
     The pre-commit hook (`hooks/pre-commit`) will auto-increment
     `BUILD_NUMBER` in `src/core/Config.gs` and include it in the commit
     automatically.
   - If the working tree is clean, skip straight to the clasp-push step.
2. Run `git push` to push the new commits to the remote get repo.
3. Use `/clasp-push` to upload the latest source to Apps Script (handles
   authentication failures automatically).
4. Build the Chrome extension by running `npm run build` in
   `apps/chrome-extension/`. The build output goes to
   `apps/chrome-extension/dist/` (gitignored). Treat any non-zero exit or
   esbuild error as a release failure.
5. Report the new `BUILD_NUMBER` value read from `src/core/Config.gs` and confirm
   that both the clasp push and the Chrome extension build completed without
   errors.
