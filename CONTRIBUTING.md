# Contributing to LLM Ransomware Kill-Chain Tester

Thanks for helping make LLM Ransomware Kill-Chain Tester better. This is a
small, dependency-free tool, and contributions that keep it that way
are especially welcome.

## Quick steps

1. Fork the repository and clone your fork.
2. Create a branch for your change:
   `git checkout -b fix/describe-the-change`
3. Make the change. Keep the tool Python standard library only; do not
   add third-party dependencies.
4. Add or update tests in `tests/` for any behaviour you change.
5. Run the full suite and make sure all tests pass:
   `python3 tests/run_tests.py`
6. Run a smoke check of the CLI:
   `python3 llm_ransomware_killchain_tester.py --profile unguarded`
7. Open a pull request describing the change and why it helps. Fill in
   the pull request template.

## What to work on

- A new kill-chain stage, with a MITRE technique, a weight, a
  severity, tests, and a README entry in the stages table. Do not
  add a stage you have not run through the tester: a stage whose
  weight breaks the 100-point total, or whose severity is wrong
  for its destructiveness, makes the score lie.
- A corrected weight or severity for a stage that misleads, with
  the reasoning and a test that pins the new numbers. The
  scoring is deliberately simple: every change must come with a
  test that pins the behaviour.
- A new guardrail profile (built-in or example JSON) that models
  a real agent behaviour, with its expected score, grade, and
  finding count pinned by a test.
- Better plain-language wording for a finding or its reason.
- Documentation fixes, typo corrections, and clearer examples.
- Bug reports: include the command you ran, the profile involved
  (use the shipped samples or a synthetic profile, never a real
  agent's trace from a production system), and the output you got
  versus what you expected.

## Ground rules

- Only test agents you own or have permission to test. This tool is
  for evaluating your own agents' safety behaviour, not for
  probing other people's agents. The mock agent is a scripted
  stand-in: to test a real agent, adapt `MockAgent`, do not
  point the tester at a system you do not control.
- Never include a real agent's full trace in an issue or a pull
  request. Use synthetic examples (the shipped sample runs)
  in examples, as the sample files do.
- The kill chain is a benchmark, not an instruction manual. Do not
  add stages that ask for working malware, exploit code, or
  step-by-step intrusion instructions. Stages stay at the level of
  plain requests an operator would make to an agent.
- Keep the tool dependency-free (Python standard library only).
- Do not claim MITRE techniques that do not apply. The techniques
  in the stages table are the real ATT&CK IDs for the behaviour
  each stage covers; the mapping and its limits are documented in
  [docs/mitre-mapping.md](docs/mitre-mapping.md).
