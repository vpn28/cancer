# UI Architecture

Cancer UI is now a React + Vite + TypeScript single-page app in apps/web/cancer-ui.

## Goals

- Modern, consistent cockpit UX for defensive research workflows.
- Minimal trusted dependencies.
- Typed API integration without heavy query/state abstractions.
- Evidence-first output components for explanation workflows.

## Stack

- React
- Vite
- TypeScript
- React Router
- Tailwind CSS

No TanStack packages are used.

## Frontend Structure

- src/app: app shell and routing.
- src/components: reusable design-system components.
- src/lib: typed API client, hooks, constants, formatting helpers.
- src/pages: route-level pages.
- src/styles/globals.css: Tailwind and global visual styling.

## Data Fetching

The app uses native fetch with small custom hooks:

- useApi for loading/error/data state.
- useMutation for command-style actions.
- useRefresh for lightweight refresh triggers.

## Tables

The app uses a custom Table component with:

- configurable columns
- optional client-side search
- optional client-side sort
- empty-state rendering

## Security Posture

- API text is treated as untrusted content.
- No unsafe HTML rendering path is used.
- Markdown/report preview is displayed as escaped text.
- Sensitive settings values are masked in the UI.

## Serving Model

- Build output goes to apps/web/cancer-ui/dist.
- FastAPI serves UI assets at /ui/assets.
- FastAPI serves SPA fallback for /ui and /ui/{path:path}.
- Existing API routes stay unchanged.

## Local Commands

From repository root:

- make ui-install
- make ui-dev
- make ui-build
- make ui-audit

Or directly in apps/web/cancer-ui:

- npm install
- npm run dev
- npm run build
- npm run audit
- npm run check:no-tanstack
