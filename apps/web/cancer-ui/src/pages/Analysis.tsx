import { useParams } from "react-router-dom";

import { PageContainer } from "../app/layout/PageContainer";
import { Button } from "../components/Button";
import { Card } from "../components/Card";
import { CodeBlock } from "../components/CodeBlock";
import { ErrorState } from "../components/ErrorState";
import { LoadingState } from "../components/LoadingState";
import { PageHeader } from "../components/PageHeader";
import { StatusBadge } from "../components/StatusBadge";
import { api } from "../lib/api";
import { toPrettyJson } from "../lib/format";
import { useApi, useMutation, useRefresh } from "../lib/hooks";

export function Analysis() {
  const { artifactId = "" } = useParams();
  const { version, refresh } = useRefresh();
  const query = useApi(() => api.getAnalysis(artifactId), [artifactId, version]);
  const runMutation = useMutation(() => api.runAnalysis(artifactId));

  const onRun = async () => {
    await runMutation.execute(undefined);
    refresh();
  };

  return (
    <PageContainer>
      <PageHeader
        title="Static analysis"
        subtitle="Lightweight artifact analysis and warning review."
        action={<Button onClick={onRun} disabled={runMutation.loading}>Run analysis</Button>}
      />

      {runMutation.error ? <ErrorState message={runMutation.error} /> : null}
      {query.loading ? <LoadingState label="Loading analysis" /> : null}
      {query.error ? <ErrorState message={query.error} /> : null}

      {query.data ? (
        <div className="grid gap-4 lg:grid-cols-2">
          <Card title="Summary">
            <p className="text-sm">Status: <StatusBadge value={query.data.status} /></p>
            <p className="mt-2 text-sm">Format: {query.data.file_format}</p>
            <p className="mt-1 text-sm">Architecture: {query.data.architecture}</p>
            <p className="mt-1 text-sm">Platform: {query.data.platform}</p>
          </Card>

          <Card title="Hardening">
            <CodeBlock code={toPrettyJson(query.data.hardening)} />
          </Card>

          <Card title="Suspicious APIs">
            <CodeBlock code={query.data.suspicious_apis.join("\n") || "None"} />
          </Card>

          <Card title="Warnings">
            <CodeBlock code={query.data.warnings.join("\n") || "None"} />
          </Card>
        </div>
      ) : null}
    </PageContainer>
  );
}
