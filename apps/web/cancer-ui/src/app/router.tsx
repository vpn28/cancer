import { createBrowserRouter } from "react-router-dom";

import { App } from "./App";
import { BASENAME } from "../lib/constants";
import { ChatPage } from "../chat/ChatPage";
import { Agent } from "../pages/Agent";
import { Analysis } from "../pages/Analysis";
import { ArtifactDetail } from "../pages/ArtifactDetail";
import { Artifacts } from "../pages/Artifacts";
import { Crashes } from "../pages/Crashes";
import { Diffs } from "../pages/Diffs";
import { Functions } from "../pages/Functions";
import { Fuzzing } from "../pages/Fuzzing";
import { Harnesses } from "../pages/Harnesses";
import { MCP } from "../pages/MCP";
import { Reports } from "../pages/Reports";
import { Settings } from "../pages/Settings";

export const router = createBrowserRouter(
  [
    // ── Chat-first routes (ChatPage has its own shell) ──
    { path: "/", element: <ChatPage /> },
    { path: "/chat", element: <ChatPage /> },
    { path: "/chat/:threadId", element: <ChatPage /> },

    // ── Legacy workflow routes (use existing AppShell) ──
    {
      path: "/artifacts",
      element: <App />,
      children: [
        { index: true, element: <Artifacts /> },
        { path: ":artifactId", element: <ArtifactDetail /> },
      ],
    },
    {
      path: "/analysis/:artifactId",
      element: <App />,
      children: [{ index: true, element: <Analysis /> }],
    },
    {
      path: "/functions/:artifactId",
      element: <App />,
      children: [{ index: true, element: <Functions /> }],
    },
    { path: "/harnesses",  element: <App />, children: [{ index: true, element: <Harnesses /> }] },
    { path: "/fuzzing",    element: <App />, children: [{ index: true, element: <Fuzzing /> }] },
    { path: "/crashes",    element: <App />, children: [{ index: true, element: <Crashes /> }] },
    { path: "/diffs",      element: <App />, children: [{ index: true, element: <Diffs /> }] },
    { path: "/reports",    element: <App />, children: [{ index: true, element: <Reports /> }] },
    { path: "/agent",      element: <App />, children: [{ index: true, element: <Agent /> }] },
    { path: "/mcp",        element: <App />, children: [{ index: true, element: <MCP /> }] },
    { path: "/settings",   element: <App />, children: [{ index: true, element: <Settings /> }] },
  ],
  { basename: BASENAME },
);

