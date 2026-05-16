// PreToolUse hook: require approval before modifying existing test files.
// New test files (Write to a path that doesn't exist yet) are allowed without prompting.
const fs = require('fs');
const input = JSON.parse(fs.readFileSync(0, 'utf8'));
const fp = (input.tool_input && input.tool_input.file_path) || '';
const testDirRe = /[\\/](tests|test-specs|test-emails)[\\/]/;
if (testDirRe.test(fp) && fs.existsSync(fp)) {
  const name = fp.split(/[\\/]/).pop();
  console.log(JSON.stringify({
    hookSpecificOutput: {
      hookEventName: 'PreToolUse',
      permissionDecision: 'ask',
      permissionDecisionReason: 'Modifying existing test file: ' + name
    }
  }));
} else {
  console.log('{}');
}
