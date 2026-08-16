import { PageContainer } from "../app/layout/PageContainer";
import { Card } from "../components/Card";
import { CodeBlock } from "../components/CodeBlock";
import { PageHeader } from "../components/PageHeader";

const SAMPLE_CONFIG = `{
  "mcpServers": {
    "cancer": {
      "command": "cancer",
      "args": ["mcp", "serve"],
      "cwd": "<workspace-path>"
    }
  }
}`;

export function MCP() {
  return (
    <PageContainer>
      <PageHeader title="MCP" subtitle="Stdio MCP integration and tool approval model overview." />

      <Card title="Server command">
        <CodeBlock code="cancer mcp serve" />
      </Card>

      <Card title="Client configuration">
        <CodeBlock code={SAMPLE_CONFIG} />
      </Card>

      <Card title="Safety model">
        <ul className="list-disc pl-5 text-sm text-slate-200">
          <li>Read-only tools expose metadata hints.</li>
          <li>Mutating workflows are approval-gated.</li>
          <li>Unsupported or unsafe requests are blocked.</li>
        </ul>
      </Card>
    </PageContainer>
  );
}
