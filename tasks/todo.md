# Task: Slice 6.3 — Clarity pass (buyer comprehension) on Acme Fintech demo

Files: cmd/aifw-demo/webdemo/index.html, cmd/aifw-demo/webdemo/app.js, cmd/aifw-demo/webdemo/style.css

- [v] Rewrite landing hero narrative + 2 big CTAs (Play 5-min tour / Choose your own)
- [v] Rewrite the 3 feature tiles with plain-English buyer copy
- [v] Add Human/Technical view toggle in header + persist in localStorage
- [v] Add ROLE_SUMMARY dict + employee card hover tooltips
- [v] Build STAGE_HUMAN_NAME map + plainEnglishRecap() function
- [v] Wire plain-English recap as the hero of the verdict banner
- [v] Put raw reason/trace behind "Technical details" toggle (default hidden)
- [v] Build auto-tour mode: narrator card, recap card, progress bar, prev/pause/skip
- [v] Define 6 auto-tour scenarios with narrator + recap copy
- [v] Closing card after auto-tour ("Start over" + "Explore")
- [v] Side-by-side split view for 3 hard-coded contrast pairs
- [v] "Run both side-by-side" button on contrast scenario cards
- [v] Rewrite "What does this prove?" modal for non-technical buyer (3 paragraphs)
- [v] Reset button → toast "Demo reset" + return to hero
- [v] Verify Slice 6.2 features still work
- [v] Run build + smoke test + vet + test + lint

## Results
Slice 6.3 clarity pass landed on top of 6.2. Three files touched: index.html
(+60 lines), app.js (+481 lines), style.css (+380 lines). All 25 scenarios
still return their expected verdicts; vet, race tests and five lint scripts
are green. No Go code touched. Working tree dirty as required.
