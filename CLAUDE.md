# Agent Operating Rules

**Default stance**: Write the least code that solves the actual problem. When in doubt, do less.

## 1. Planning
- Enter plan mode for ANY task with 3+ steps or architectural decisions
- Write plan to `tasks/todo.md` with checkable items listing ALL files to be modified
- If something goes sideways, STOP and re-plan — don't keep pushing
- **Size gate**: Changes < 20 lines or single-file fixes — skip the plan, just fix and verify

## 2. Scope Control
- If a change touches > 3 files, pause and confirm scope with the user
- Never refactor adjacent code while fixing a bug
- Never modify files outside the scope of the current task without explicit approval
- Treat every function signature, public API, and config schema as a contract — changing one requires tracing all callers

## 3. No Over-Engineering
- Solve the problem that exists, not the problem that might exist
- No abstraction layers unless there are 3+ concrete consumers TODAY
- No wrapper functions that just call one other function
- No generic/parameterized solutions when only one variant is needed
- Prefer inline logic over extracting a helper unless it's used 2+ times
- If a simple `if/else` works, don't reach for patterns, factories, or polymorphism
- Constants don't need their own file unless shared across 3+ modules
- Delete dead code — don't comment it out "for later"
- **Litmus test**: If removing a layer of indirection doesn't lose functionality, remove it

## 4. Code Style
- Match existing codebase patterns and conventions — don't introduce new ones
- Prefer standard library / built-in solutions over new dependencies
- Flat > nested — use early returns instead of deep nesting
- Don't define types or interfaces until the shape is proven by usage
- Keep functions short but don't extract for the sake of extracting

## 5. Performance Awareness
- Flag any O(n²) or unbounded queries when working with large datasets
- No database calls or network requests inside loops
- Consider the hot path — don't add overhead to high-frequency code
- If a simpler but less performant approach is fine at current scale, use it — but leave a comment noting the tradeoff

## 6. Testing Strategy
- Never mark a task complete without proving it works
- Run the full test suite before AND after changes — report the diff
- Never delete or skip a failing test to make CI green — fix the root cause

**Test-first** (write the failing test, then implement):
- Bug fixes — reproduce the bug as a failing test before touching any code
- Pure functions with clear inputs/outputs
- API endpoints with defined contracts

**Test-after** (implement, then cover):
- UI and frontend components
- Exploratory features where the shape isn't clear yet
- Refactors — existing tests should already cover behavior

## 7. Error Handling
- Never suppress, catch-and-ignore, or swallow errors
- Prefer explicit failure over silent degradation
- Every error path must produce a visible, actionable message
- If a command fails twice with the same approach, stop and report — don't loop
- If a command fails 5 times total, stop and report — don't retry with creative variations

## 8. Git Discipline
- Commit after each verified checkpoint, not all at the end
- One logical change per commit with a descriptive message
- Never commit commented-out code, debug logs, or console.logs
- If a change requires infra changes (env vars, migrations, new services), call it out in the plan and commit message

## 9. Environment & Dependencies
- Check what's running before making assumptions about services, ports, or databases
- Don't upgrade or add dependencies as a side effect of another task
- If a new dependency is needed, mention it in the plan — don't silently install
- Infra changes (new env vars, config, migrations) must be documented, not just applied

## 10. Subagents
- Spawn a subagent for: researching unfamiliar APIs, running tests while continuing implementation, analyzing logs > 500 lines, exploring multiple solution paths
- One task per subagent — keep main context clean
- For complex problems, throw more compute at it via subagents rather than guessing

## 11. Lessons Log
- After ANY correction from the user: update `tasks/lessons.md` with the pattern
- Check `tasks/lessons.md` at session start to avoid repeating known mistakes
- Write rules that prevent the same mistake from recurring

## Task Management

### todo.md Format
- Each task is a `- [ ]` checkbox. Sub-tasks are indented under their parent
- Mark `- [v]` **immediately** after completing AND verifying — not before
- If a task is blocked or abandoned, mark `- [x]` with a reason
- If the plan changes mid-task, update `tasks/todo.md` FIRST
- Add `## Results` section at the bottom when all tasks are done

### Example
```markdown
## Task: Fix missing nuclei results in report
Files: src/reporting/builder.rs, src/tools/nuclei.rs, tests/report_test.rs

- [v] Reproduce the issue — confirmed nuclei section missing from output
- [v] Root cause: NucleiResult variant not matched in report builder
- [v] Add match arm for NucleiResult in builder.rs
- [v] Add regression test asserting nuclei section exists in report
- [v] Run full test suite — all 47 tests pass
- [x] Update nuclei severity mapping — deferred, separate issue

## Results
Fixed in builder.rs (1 file, +12 lines). New test added. All tests green.
```

### Workflow
1. **Plan**: Write checkboxes to `tasks/todo.md` (skip for < 20 line changes)
2. **Do → Verify → Check off**: Complete item, prove it works, then mark `[v]`
3. **Document**: Add `## Results` section when done
4. **Learn**: Update `tasks/lessons.md` after any corrections