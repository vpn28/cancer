# Dependency Policy

Cancer uses a minimal trusted dependency policy.

## Principles

- Keep dependencies minimal.
- Prefer standard platform APIs and small internal helpers.
- Add dependencies only when there is a clear, justified need.
- Avoid dependency-heavy abstractions for simple problems.
- Keep lockfiles committed and reviewable.

## Approved Frontend Dependencies

- react
- react-dom
- react-router-dom
- vite
- typescript
- tailwindcss
- postcss
- autoprefixer
- @vitejs/plugin-react
- type packages required for TypeScript builds

## Banned Dependencies (Current Policy)

- All @tanstack packages

## Current Non-Goals

- No heavy table/query/state frameworks.
- No large UI framework dependencies.
- No large charting dependencies in this phase.

## How To Propose A New Dependency

1. Document why native APIs/internal helpers are insufficient.
2. Evaluate maintenance activity and trust profile.
3. Evaluate transitive dependency size and risk.
4. Add rationale to docs/ui.md or a PR note.
5. Run npm audit after adding it.

## Required Checks

- package-lock.json must be committed.
- npm run check:no-tanstack must pass.
- npm run audit should be run regularly.

## Enforcement

- apps/web/cancer-ui/scripts/check-no-tanstack.mjs checks package.json and package-lock.json.
- tests/test_ui_dependency_policy.py fails if @tanstack appears in package.json or package-lock.json.
