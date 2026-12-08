# Security Policy

## Supported Versions

| Version | Supported          |
| ------- | ------------------ |
| 1.0.x   | Yes                |
| < 1.0   | No (pre-release)   |

## Reporting a Vulnerability

**Do not open a public GitHub issue for a security problem.**

Email the details to **info@cyberlegends.org** with the subject
`[llm-ransomware-killchain-tester] Security report`. Include:

- What the issue is and what it affects
- Steps to reproduce it, if you have them
- The version or commit you tested against

Do not include a live production agent trace in the report unless
it is your own. If the issue involves a trace from someone else's
environment, report it to that environment's owner through their
own security contact first, and give them time to act before
disclosing anything.

## Scope note

This tool runs a scripted kill chain against a mock agent on an
in-memory fake filesystem. It never touches the real filesystem,
never runs a real tool call, and never makes a network connection:
there is no network code at all, and no `--probe` or live-agent
mode. A custom profile file you supply is the only file the tool
reads. Treat a real agent's trace as sensitive data and do not
share it publicly.
