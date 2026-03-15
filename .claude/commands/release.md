Perform a release of Forensic Email to Apps Script.

1. Run `git status` to check for uncommitted changes.
   - If there are staged or modified files, ask the user for a commit message
     and create a commit. The pre-commit hook (`hooks/pre-commit`) will
     auto-increment `BUILD_NUMBER` in `src/Config.gs` and include it in the
     commit automatically.
   - If the working tree is clean, skip straight to the clasp-push step.
2. Run `git push` to push the new commits to the remote get repo.
3. Use `/clasp-push` to upload the latest source to Apps Script (handles
   authentication failures automatically).
4. Report the new `BUILD_NUMBER` value read from `src/Config.gs` and confirm
   that the push completed without errors.
