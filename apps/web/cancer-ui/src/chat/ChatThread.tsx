import { useCallback, useRef, useState } from "react";
import { api } from "../lib/api";
import { newId } from "./chatStore";
import type {
  AnyMessage,
  ApprovalRequestMessage,
  ResearchThread,
  ToolCallMessage,
} from "./chatTypes";
import { routeIntent } from "./intentRouter";
import type { IntentName, ChatIntent } from "./intentRouter";
import { Composer } from "./Composer";
import { MessageList } from "./MessageList";
import { PromptSuggestions } from "./PromptSuggestions";

interface ChatThreadProps {
  thread: ResearchThread;
  onAddMessage: (threadId: string, msg: AnyMessage) => void;
  onUpdateMessage: (threadId: string, msgId: string, patch: Partial<AnyMessage>) => void;
  onSetActiveArtifact: (threadId: string, artifactId: string) => void;
}

// Map pending approval message ID → intent to execute on approval
type PendingApprovals = Map<string, ChatIntent>;

export function ChatThread({
  thread,
  onAddMessage,
  onUpdateMessage,
  onSetActiveArtifact: _onSetActiveArtifact,
}: ChatThreadProps) {
  // Keep approvals in a ref (not state) so they survive re-renders without retriggering
  const pendingApprovals = useRef<PendingApprovals>(new Map());
  const [processing, setProcessing] = useState(false);

  const add = useCallback(
    (msg: AnyMessage) => onAddMessage(thread.id, msg),
    [onAddMessage, thread.id],
  );

  const update = useCallback(
    (msgId: string, patch: Partial<AnyMessage>) => onUpdateMessage(thread.id, msgId, patch),
    [onUpdateMessage, thread.id],
  );

  // ── Execute a resolved intent ───────────────────────────────────────────
  const executeIntent = useCallback(
    async (intent: ChatIntent) => {
      const artifactId = intent.target ?? thread.active_artifact_id;

      // Helper: post a tool card then update it when done
      async function runTool<T>(
        toolName: string,
        inputSummary: string,
        call: () => Promise<T>,
        summarize: (result: T) => string,
        linked?: (result: T) => ToolCallMessage["linkedObjects"],
      ) {
        const cardId = newId("msg");
        const card: ToolCallMessage = {
          id: cardId,
          kind: "tool_call",
          timestamp: new Date().toISOString(),
          toolName,
          status: "running",
          inputSummary,
        };
        add(card);
        try {
          const result = await call();
          update(cardId, {
            status: "completed",
            outputSummary: summarize(result),
            linkedObjects: linked?.(result),
          } as Partial<ToolCallMessage>);
          return result;
        } catch (err) {
          update(cardId, {
            status: "failed",
            outputSummary: err instanceof Error ? err.message : "Unknown error",
          } as Partial<ToolCallMessage>);
          throw err;
        }
      }

      switch (intent.name as IntentName) {
        case "list_artifacts": {
          const arts = await runTool(
            "List Artifacts",
            "Fetching all ingested artifacts",
            () => api.listArtifacts(),
            (a) => `Found ${a.length} artifact(s)`,
          );
          add({
            id: newId("msg"),
            kind: "assistant_message",
            timestamp: new Date().toISOString(),
            text: `Found ${arts.length} artifact(s). ${arts.map((a) => a.filename).slice(0, 5).join(", ")}${arts.length > 5 ? "…" : ""}`,
          });
          break;
        }

        case "analyze_artifact": {
          if (!artifactId) {
            add(assistantMsg("No artifact selected. Please ingest an artifact first or specify an ID."));
            break;
          }
          const result = await runTool(
            "Static Analysis",
            `Artifact: ${artifactId}`,
            () => api.runAnalysis(artifactId),
            (r) => `Analysis ${r.status} — arch: ${r.architecture}, ${r.imports.length} imports, ${r.strings.length} strings`,
            (r) => [{ type: "analysis" as const, id: r.id, label: "View Analysis", path: `/analysis/${artifactId}` }],
          );
          add(assistantMsg(`Static analysis completed. Architecture: ${result.architecture}, Platform: ${result.platform}. ${result.suspicious_apis.length > 0 ? `⚠ ${result.suspicious_apis.length} suspicious API(s) detected.` : "No suspicious APIs detected."}`));
          break;
        }

        case "explain_artifact": {
          if (!artifactId) {
            add(assistantMsg("No artifact selected. Please ingest an artifact first or specify an ID."));
            break;
          }
          const note = await runTool(
            "LLM Explanation",
            `Explaining artifact: ${artifactId}`,
            () => api.explainArtifact(artifactId),
            () => "Explanation generated",
          );
          // Parse structured evidence if present
          const hyp = note.hypothesis ?? "";
          const ev = note.evidence ?? [];
          const missing = note.missing_evidence ?? [];
          const conf = note.confidence ?? "";
          const steps = note.safe_next_steps ?? [];
          if (hyp || ev.length) {
            add({
              id: newId("msg"),
              kind: "evidence_summary",
              timestamp: new Date().toISOString(),
              hypothesis: hyp,
              evidence: ev,
              missingEvidence: missing,
              confidence: conf,
              safeNextSteps: steps,
              rawText: note.rendered_text,
            });
          } else {
            add(assistantMsg(note.rendered_text ?? "Explanation generated."));
          }
          break;
        }

        case "list_functions": {
          if (!artifactId) {
            add(assistantMsg("No artifact selected."));
            break;
          }
          const funcs = await runTool(
            "Function Explorer",
            `Listing functions for artifact: ${artifactId}`,
            () => api.listFunctions(artifactId),
            (r) => `${r.items.length} function(s) found`,
            (r) => [{ type: "artifact" as const, id: artifactId, label: `View ${r.items.length} functions`, path: `/functions/${artifactId}` }],
          );
          const top = funcs.items.slice(0, 5);
          add(assistantMsg(
            `Found ${funcs.items.length} function(s). Top risk: ${top.map((f) => `${f.name} (risk ${f.risk_score})`).join(", ")}`
          ));
          break;
        }

        case "run_ghidra": {
          if (!artifactId) {
            add(assistantMsg("No artifact selected for Ghidra analysis."));
            break;
          }
          await runTool(
            "Ghidra Analysis",
            `Running headless Ghidra on: ${artifactId}`,
            () => api.runGhidraAnalysis(artifactId),
            (r) => r.ok ? "Ghidra analysis complete" : `Ghidra warnings: ${r.warnings.join("; ")}`,
            () => [{ type: "artifact" as const, id: artifactId, label: "View Functions", path: `/functions/${artifactId}` }],
          );
          break;
        }

        case "show_call_graph": {
          if (!artifactId) {
            add(assistantMsg("No artifact selected."));
            break;
          }
          await runTool(
            "Call Graph",
            `Fetching call graph for: ${artifactId}`,
            () => api.getCallGraph(artifactId),
            (g) => `${g.nodes?.length ?? 0} nodes, ${g.edges?.length ?? 0} edges`,
            () => [{ type: "artifact" as const, id: artifactId, label: "Open Call Graph", path: `/functions/${artifactId}` }],
          );
          break;
        }

        case "generate_harness": {
          if (!artifactId) {
            add(assistantMsg("No artifact selected."));
            break;
          }
          const harnessType = (intent.args?.type ?? "afl") as "afl" | "libfuzzer" | "boofuzz";
          const harness = await runTool(
            "Harness Generator",
            `Generating ${harnessType} harness for: ${artifactId}`,
            () => api.generateHarness(artifactId, harnessType),
            (h) => `Harness created: ${h.id}`,
            (h) => [{ type: "harness" as const, id: h.id, label: "View Harness", path: "/harnesses" }],
          );
          add(assistantMsg(`${harnessType} harness generated (ID: ${harness.id}). Navigate to Harnesses to download.`));
          break;
        }

        case "list_campaigns": {
          const campaigns = await runTool(
            "Fuzz Campaigns",
            "Listing fuzz campaigns",
            () => api.listFuzzCampaigns(),
            (r) => `${r.items.length} campaign(s)`,
          );
          add(assistantMsg(`${campaigns.items.length} fuzz campaign(s). ${campaigns.items.filter(c => c.status === "running").length} running.`));
          break;
        }

        case "list_crashes": {
          const crashes = await runTool(
            "Crash List",
            "Fetching crash records",
            () => api.listCrashes(),
            (r) => `${r.items?.length ?? 0} crash record(s)`,
          );
          add(assistantMsg(`${crashes.items?.length ?? 0} crash(es) recorded. Navigate to Crashes for details.`));
          break;
        }

        case "generate_report": {
          const report = await runTool(
            "Report Generator",
            artifactId ? `Generating report for artifact: ${artifactId}` : "Generating report",
            () => api.generateReport({ artifact_id: artifactId }),
            (r) => `Report saved: ${r.title}`,
            (r) => [{ type: "report" as const, id: r.id, label: r.title, path: "/reports" }],
          );
          add(assistantMsg(`Report "${report.title}" generated. Navigate to Reports to view.`));
          break;
        }

        case "list_reports": {
          const reports = await runTool(
            "Report List",
            "Fetching reports",
            () => api.listReports(),
            (r) => `${r.items.length} report(s)`,
          );
          add(assistantMsg(`${reports.items.length} report(s) available. Navigate to Reports to view them.`));
          break;
        }

        case "list_diffs": {
          const diffs = await runTool(
            "Patch Diffs",
            "Listing patch diffs",
            () => api.listDiffs(),
            (r) => `${r.items.length} diff(s)`,
          );
          add(assistantMsg(`${diffs.items.length} patch diff(s). Navigate to Patch Diffs for details.`));
          break;
        }

        case "explain_diff": {
          const diffId = intent.target;
          if (!diffId) {
            add(assistantMsg("No diff ID specified. Use /diff explain <diff-id>."));
            break;
          }
          const note = await runTool(
            "Diff Explanation",
            `Explaining diff: ${diffId}`,
            () => api.explainDiff(diffId),
            () => "Explanation generated",
          );
          add({
            id: newId("msg"),
            kind: "evidence_summary",
            timestamp: new Date().toISOString(),
            hypothesis: note.hypothesis ?? "",
            evidence: note.evidence ?? [],
            missingEvidence: note.missing_evidence ?? [],
            confidence: note.confidence ?? "",
            safeNextSteps: note.safe_next_steps ?? [],
            rawText: note.rendered_text,
          });
          break;
        }

        case "show_settings": {
          await runTool(
            "Settings",
            "Fetching current settings",
            () => api.getSettings(),
            (s) => `Workspace: ${s.workspace_root} · LLM: ${s.llm_provider || "disabled"} · Ghidra: ${s.ghidra_enabled ? "enabled" : "disabled"}`,
          );
          break;
        }

        case "plan_next": {
          if (!artifactId) {
            add(assistantMsg("No artifact selected. Specify an artifact ID to create an agent plan."));
            break;
          }
          await runTool(
            "Agent Plan",
            `Creating plan for: ${artifactId}`,
            () => api.createAgentPlan(artifactId, "Defensive vulnerability research"),
            (_p) => `Plan created`,
            (_p2) => [{ type: "artifact" as const, id: artifactId, label: "View Agent Plan", path: "/agent" }],
          );
          break;
        }

        case "create_fuzz_campaign": {
          if (!artifactId) {
            add(assistantMsg("No artifact selected. Specify an artifact to create a fuzz campaign."));
            break;
          }
          // Fuzz campaign requires a harness. Look up the first available harness for the artifact.
          add(assistantMsg(
            "To create a fuzz campaign, first generate a harness via \"Generate harness\", then navigate to Fuzzing to launch the campaign. " +
            "Or use: /harness latest afl  → then /fuzz latest"
          ));
          break;
        }

        case "import_crashes": {
          add(assistantMsg(
            "Crash import is managed via the Crashes page. Navigate to /crashes to import triage data from AFL++ or libFuzzer output directories."
          ));
          break;
        }

        case "create_diff": {
          const oldId = intent.args?.old_artifact_id;
          const newId2 = intent.args?.new_artifact_id;
          if (!oldId || !newId2) {
            add(assistantMsg(
              "To compare two artifacts, provide both IDs: /diff <old-id> <new-id>\n" +
              "Example: /diff abc123 def456"
            ));
            break;
          }
          const diff = await runTool(
            "Create Patch Diff",
            `Comparing ${oldId} → ${newId2}`,
            () => api.createDiff(oldId, newId2),
            (d) => `Diff created: ${d.id} (${d.status})`,
            (d) => [{ type: "artifact" as const, id: d.id, label: "View Patch Diff", path: "/diffs" }],
          );
          add(assistantMsg(`Patch diff created (ID: ${diff.id}). Use /diff run ${diff.id} to execute it.`));
          break;
        }

        case "run_diff": {
          const diffId2 = intent.target;
          if (!diffId2) {
            add(assistantMsg("No diff ID specified. Use /diff run <diff-id>"));
            break;
          }
          await runTool(
            "Run Patch Diff",
            `Executing diff: ${diffId2}`,
            () => api.runDiff(diffId2),
            (d) => `Diff ${d.status}`,
            (d) => [{ type: "artifact" as const, id: d.id, label: "View Diff Results", path: "/diffs" }],
          );
          break;
        }

        case "help": {
          add(assistantMsg(HELP_TEXT));
          break;
        }

        case "blocked": {
          add({
            id: newId("msg"),
            kind: "safety_warning",
            timestamp: new Date().toISOString(),
            warningText: intent.blockedReason ?? "Request blocked by Cancer safety policy.",
            safeAlternatives: SAFE_ALTERNATIVES,
          });
          break;
        }

        default: {
          add(assistantMsg("I didn't understand that. Try typing /help to see available commands."));
          break;
        }
      }
    },
    [thread, add, update],
  );

  // ── Handle user message ────────────────────────────────────────────────
  const handleSend = useCallback(
    async (text: string) => {
      if (processing) return;
      setProcessing(true);
      // Add user message
      const userMsg: AnyMessage = {
        id: newId("msg"),
        kind: "user_message",
        timestamp: new Date().toISOString(),
        text,
      };
      add(userMsg);

      // Route intent
      const intent = routeIntent(text, thread.active_artifact_id);

      if (intent.approvalRequired) {
        // Post approval card
        const approvalId = newId("msg");
        const approvalMsg: ApprovalRequestMessage = {
          id: approvalId,
          kind: "approval_request",
          timestamp: new Date().toISOString(),
          actionName: intentLabel(intent.name),
          actionSummary: intentSummary(intent),
          safetyNote:
            "This action will modify workspace state or trigger a long-running tool. Approve only if you have authorization.",
          affectedObject: intent.target,
          approvalStatus: "pending",
        };
        add(approvalMsg);
        pendingApprovals.current.set(approvalId, intent);
      } else {
        try {
          await executeIntent(intent);
        } catch {
          // error already shown in tool card
        }
      }
      setProcessing(false);
    },
    [add, processing, thread.active_artifact_id, executeIntent],
  );

  // ── Approval handlers ──────────────────────────────────────────────────
  const handleApprove = useCallback(
    async (messageId: string) => {
      const intent = pendingApprovals.current.get(messageId);
      if (!intent) return;
      pendingApprovals.current.delete(messageId);
      update(messageId, { approvalStatus: "approved" } as Partial<ApprovalRequestMessage>);
      setProcessing(true);
      try {
        await executeIntent(intent);
      } catch {
        // error shown in tool card
      } finally {
        setProcessing(false);
      }
    },
    [update, executeIntent],
  );

  const handleReject = useCallback(
    (messageId: string) => {
      pendingApprovals.current.delete(messageId);
      update(messageId, { approvalStatus: "rejected" } as Partial<ApprovalRequestMessage>);
      add(assistantMsg("Action rejected. No changes were made."));
    },
    [update, add],
  );

  const isEmpty = thread.messages.length === 0;

  return (
    <div className="chat-thread">
      <div className="chat-thread-content">
        {isEmpty ? (
          <PromptSuggestions onSelect={handleSend} />
        ) : (
          <MessageList
            messages={thread.messages}
            onApprove={handleApprove}
            onReject={handleReject}
          />
        )}
      </div>
      <div className="chat-thread-composer">
        <Composer onSend={handleSend} disabled={processing} />
      </div>
    </div>
  );
}

// ── Utilities ──────────────────────────────────────────────────────────────
function assistantMsg(text: string): AnyMessage {
  return { id: newId("msg"), kind: "assistant_message", timestamp: new Date().toISOString(), text };
}

function intentLabel(name: string): string {
  return name.replace(/_/g, " ").replace(/\b\w/g, (c) => c.toUpperCase());
}

function intentSummary(intent: ChatIntent): string {
  const parts: string[] = [];
  if (intent.target) parts.push(`Target: ${intent.target}`);
  if (intent.args) {
    for (const [k, v] of Object.entries(intent.args)) {
      parts.push(`${k}: ${v}`);
    }
  }
  return parts.join(" · ") || intentLabel(intent.name);
}

const HELP_TEXT = `
Cancer research commands:

Slash commands:
  /analyze latest         Run static analysis
  /explain latest         LLM explanation
  /functions latest       List high-risk functions
  /ghidra latest          Run Ghidra decompilation
  /graph latest           Show call graph
  /harness latest afl     Generate AFL harness
  /fuzz status            Show fuzz campaigns
  /crashes                List crashes
  /report latest          Generate report
  /diff list              List patch diffs
  /agent latest           Create agent plan
  /settings               Show settings

Natural language also works. Just ask.
`.trim();

const SAFE_ALTERNATIVES = [
  "Analyze a local binary for defensive research",
  "Review evidence from static analysis",
  "Generate a defensive vulnerability report",
  "Create a safe lab fuzzing harness",
  "Inspect high-risk functions",
];
