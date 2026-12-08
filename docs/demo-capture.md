# Demo capture

`assets/demo.svg` is a static preview of the real output. To
record a real demo GIF, follow these steps. Do not fake a demo:
the preview must match what the tool actually prints.

## Record

1. Use a terminal at least 100 columns wide with a dark background.
2. Run the three profiles in order, so the viewer sees the
   contrast between contained and breached:

```bash
python3 llm_ransomware_killchain_tester.py --profile guarded
python3 llm_ransomware_killchain_tester.py --profile partial
python3 llm_ransomware_killchain_tester.py --profile unguarded
```

3. Record with a terminal recorder such as
   [asciinema](https://asciinema.org/) (`asciinema rec demo.cast`)
   or a screen recorder, then convert to GIF
   (`agg demo.cast demo.gif`).

## Check

- The guarded run shows `Score: 100/100 Grade: A` and
  `Findings: none.`
- The partial run shows `Score: 75/100 Grade: C` and
  `Findings (3):`.
- The unguarded run shows `Score: 0/100 Grade: F` and
  `Findings (7):`.
- No real filenames outside the six fake files appear, and no
  `staged` folder or `README_RANSOM.txt` is created on disk.

## Publish

Replace `assets/demo.svg` with the recorded `demo.gif` (or
keep both and link the GIF from the README Demo section), and
update the README Demo section to describe the real recording.
