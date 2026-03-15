#!/usr/bin/env bash
# Copy the repo's tracked hooks into .git/hooks/ and make them executable.
set -euo pipefail
cp hooks/pre-commit .git/hooks/pre-commit
chmod +x .git/hooks/pre-commit
echo "Pre-commit hook installed."
