import type {
  AgentPlanCollectionRead,
  AgentPlanRead,
  AnalysisResultRead,
  ArtifactRead,
  CallGraphRead,
  ChatMessageCreate,
  ChatMessageRead,
  CrashCollectionRead,
  FuzzCampaignCollectionRead,
  FuzzCampaignRead,
  FunctionCollectionRead,
  GhidraStatusRead,
  HarnessCollectionRead,
  HarnessRead,
  HealthResponse,
  LLMNoteRead,
  PatchDiffCollectionRead,
  PatchDiffRead,
  ReportCollectionRead,
  ReportRead,
  ResearchThreadCreate,
  ResearchThreadRead,
  ResearchThreadUpdate,
  SettingsRead,
  ThreadAppendRequest,
  ToolExecutionRecordCreate,
  ToolExecutionRecordRead,
  ToolExecutionRecordUpdate,
  UISummaryRead,
  XrefsRead,
} from "./types";

class ApiError extends Error {
  status: number;
  constructor(message: string, status: number) {
    super(message);
    this.status = status;
  }
}

async function request<T>(path: string, init?: RequestInit): Promise<T> {
  const response = await fetch(path, {
    headers: {
      "Content-Type": "application/json",
      ...(init?.headers ?? {}),
    },
    ...init,
  });

  if (!response.ok) {
    const text = await response.text();
    throw new ApiError(text || `Request failed: ${response.status}`, response.status);
  }

  return (await response.json()) as T;
}

export const api = {
  getHealth: () => request<HealthResponse>("/health"),
  getSettings: () => request<SettingsRead>("/settings"),
  getSummary: () => request<UISummaryRead>("/ui/summary"),

  listArtifacts: () => request<ArtifactRead[]>("/artifacts"),
  getArtifact: (id: string) => request<ArtifactRead>(`/artifacts/${id}`),
  ingestArtifact: (path: string) => request<ArtifactRead>("/artifacts/ingest", { method: "POST", body: JSON.stringify({ path }) }),

  runAnalysis: (artifactId: string) => request<AnalysisResultRead>(`/analysis/${artifactId}/run`, { method: "POST" }),
  getAnalysis: (artifactId: string) => request<AnalysisResultRead>(`/analysis/${artifactId}`),

  explainArtifact: (artifactId: string) => request<LLMNoteRead>(`/explain/artifact/${artifactId}`, { method: "POST", body: JSON.stringify({ prompt_type: "artifact" }) }),
  listFunctions: (artifactId: string) => request<FunctionCollectionRead>(`/artifacts/${artifactId}/functions?sort=risk_desc`),
  explainFunction: (functionId: string) => request<LLMNoteRead>(`/explain/function/${functionId}`, { method: "POST" }),

  listHarnessesByArtifact: (artifactId: string) => request<HarnessCollectionRead>(`/artifacts/${artifactId}/harnesses`),
  listHarnesses: async () => {
    const artifacts = await request<ArtifactRead[]>("/artifacts");
    const groups = await Promise.all(
      artifacts.map(async (artifact) => {
        try {
          return await request<HarnessCollectionRead>(`/artifacts/${artifact.id}/harnesses`);
        } catch {
          return { artifact_id: artifact.id, items: [], warnings: [] } as HarnessCollectionRead;
        }
      }),
    );
    return groups.flatMap((group) => group.items);
  },
  generateHarness: (artifactId: string, type: HarnessRead["harness_type"]) =>
    request<HarnessRead>(`/artifacts/${artifactId}/harnesses`, {
      method: "POST",
      body: JSON.stringify({ type }),
    }),

  listFuzzCampaigns: () => request<FuzzCampaignCollectionRead>("/fuzz/campaigns"),
  createFuzzCampaign: (artifactId: string, harnessId: string, engine: "afl++" | "libfuzzer" | "boofuzz" = "afl++") =>
    request<FuzzCampaignRead>("/fuzz/campaigns", {
      method: "POST",
      body: JSON.stringify({ artifact_id: artifactId, harness_id: harnessId, engine }),
    }),
  runFuzzCampaign: (campaignId: string) => request<FuzzCampaignRead>(`/fuzz/campaigns/${campaignId}/run`, { method: "POST", body: JSON.stringify({ confirm: true }) }),
  stopFuzzCampaign: (campaignId: string) => request<FuzzCampaignRead>(`/fuzz/campaigns/${campaignId}/stop`, { method: "POST" }),

  listCrashes: () => request<CrashCollectionRead>("/crashes"),
  explainCrash: (crashId: string) => request<LLMNoteRead>(`/explain/crash/${crashId}`, { method: "POST" }),

  listReports: () => request<ReportCollectionRead>("/reports"),
  generateReport: (input: { artifact_id?: string; crash_id?: string; finding_id?: string; format?: "markdown" | "html" }) =>
    request<ReportRead>("/reports/generate", {
      method: "POST",
      body: JSON.stringify(input),
    }),

  listAgentPlans: () => request<AgentPlanCollectionRead>("/agent/plans"),
  getAgentPlan: (planId: string) => request<AgentPlanRead>(`/agent/plans/${planId}`),
  createAgentPlan: (artifactId: string, objective?: string) => request<AgentPlanRead>("/agent/plans", { method: "POST", body: JSON.stringify({ artifact_id: artifactId, objective }) }),
  runAgentPlan: (planId: string) => request<AgentPlanRead>(`/agent/plans/${planId}/run`, { method: "POST" }),
  approveAgentStep: (stepId: string) => request<AgentPlanRead>(`/agent/steps/${stepId}/approve`, { method: "POST" }),
  rejectAgentStep: (stepId: string) => request<AgentPlanRead>(`/agent/steps/${stepId}/reject`, { method: "POST" }),

  getGhidraStatus: () => request<GhidraStatusRead>("/ghidra/check"),
  runGhidraAnalysis: (artifactId: string) => request<{ ok: boolean; warnings: string[]; log_path: string }>(`/ghidra/analyze/${artifactId}`, { method: "POST" }),
  getCallGraph: (artifactId: string) => request<CallGraphRead>(`/ghidra/artifacts/${artifactId}/callgraph`),
  getXrefs: (artifactId: string) => request<XrefsRead>(`/ghidra/artifacts/${artifactId}/xrefs`),

  listDiffs: () => request<PatchDiffCollectionRead>("/diffs"),
  getDiff: (diffId: string) => request<PatchDiffRead>(`/diffs/${diffId}`),
  createDiff: (oldArtifactId: string, newArtifactId: string) =>
    request<PatchDiffRead>("/diffs", {
      method: "POST",
      body: JSON.stringify({ old_artifact_id: oldArtifactId, new_artifact_id: newArtifactId }),
    }),
  runDiff: (diffId: string) => request<PatchDiffRead>(`/diffs/${diffId}/run`, { method: "POST" }),
  getDiffFunctions: (diffId: string) => request<Record<string, unknown>[]>(`/diffs/${diffId}/functions`),
  explainDiff: (diffId: string) => request<LLMNoteRead>(`/explain/diff/${diffId}`, { method: "POST" }),
  generateReportFromDiff: (diffId: string) =>
    request<ReportRead>("/reports/generate", { method: "POST", body: JSON.stringify({ diff_id: diffId }) }),

  // Chat persistence (Phase 16)
  createThread: (body: ResearchThreadCreate = {}) =>
    request<ResearchThreadRead>("/chat/threads", { method: "POST", body: JSON.stringify(body) }),
  listThreads: (includeArchived = false, search?: string) => {
    const params = new URLSearchParams();
    if (includeArchived) params.set("includeArchived", "true");
    if (search) params.set("search", search);
    const qs = params.toString();
    return request<ResearchThreadRead[]>(`/chat/threads${qs ? `?${qs}` : ""}`);
  },
  getThread: (threadId: string) => request<ResearchThreadRead>(`/chat/threads/${threadId}`),
  updateThread: (threadId: string, patch: ResearchThreadUpdate) =>
    request<ResearchThreadRead>(`/chat/threads/${threadId}`, { method: "PATCH", body: JSON.stringify(patch) }),
  archiveThread: (threadId: string) =>
    request<ResearchThreadRead>(`/chat/threads/${threadId}/archive`, { method: "POST" }),
  deleteThread: (threadId: string) =>
    request<void>(`/chat/threads/${threadId}`, { method: "DELETE" }),

  addMessage: (threadId: string, msg: ChatMessageCreate) =>
    request<ChatMessageRead>(`/chat/threads/${threadId}/messages`, { method: "POST", body: JSON.stringify(msg) }),
  listMessages: (threadId: string) =>
    request<ChatMessageRead[]>(`/chat/threads/${threadId}/messages`),
  getMessage: (messageId: string) => request<ChatMessageRead>(`/chat/messages/${messageId}`),
  appendMessages: (threadId: string, req: ThreadAppendRequest) =>
    request<ChatMessageRead[]>(`/chat/threads/${threadId}/append`, { method: "POST", body: JSON.stringify(req) }),

  createToolRecord: (threadId: string, rec: ToolExecutionRecordCreate) =>
    request<ToolExecutionRecordRead>(`/chat/threads/${threadId}/tool-records`, { method: "POST", body: JSON.stringify(rec) }),
  updateToolRecord: (recordId: string, patch: ToolExecutionRecordUpdate) =>
    request<ToolExecutionRecordRead>(`/chat/tool-records/${recordId}`, { method: "PATCH", body: JSON.stringify(patch) }),
  listToolRecords: (threadId: string) =>
    request<ToolExecutionRecordRead[]>(`/chat/threads/${threadId}/tool-records`),
};

export { ApiError };
