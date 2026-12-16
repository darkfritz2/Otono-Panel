// PreToolUse guard for CLAUDE.md's rule: `pkill -f <pattern>` inside an ssh command line
// matches that ssh session's own shell (its command line contains the pattern) and kills it.
let input = '';
process.stdin.on('data', (d) => (input += d));
process.stdin.on('end', () => {
  let cmd = '';
  try {
    cmd = JSON.parse(input).tool_input?.command || '';
  } catch {
    process.exit(0);
  }
  if (/\bssh\b/.test(cmd) && /\bpkill\b[^;&|\n]*\s(-[a-zA-Z]*f\b|--full\b)/.test(cmd)) {
    console.error(
      'Blocked: pkill -f inside an ssh command kills that ssh session (CLAUDE.md). ' +
        'Stop the process by PID, or wait with `until <check>; do sleep 3; done`.',
    );
    process.exit(2);
  }
});
