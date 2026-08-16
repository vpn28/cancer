import { Card } from "./Card";

interface EvidenceBlockProps {
  hypothesis: string;
  evidence: string[];
  missingEvidence: string[];
  confidence: string;
  safeNextSteps: string[];
  rawText?: string;
}

export function EvidenceBlock({ hypothesis, evidence, missingEvidence, confidence, safeNextSteps, rawText }: EvidenceBlockProps) {
  return (
    <Card title="Evidence-first output">
      <div className="space-y-3 text-sm">
        <section>
          <h4 className="font-semibold text-cyan-300">Hypothesis</h4>
          <p className="mt-1 whitespace-pre-wrap text-slate-200">{hypothesis || "-"}</p>
        </section>
        <section>
          <h4 className="font-semibold text-cyan-300">Evidence</h4>
          <ul className="mt-1 list-disc pl-5 text-slate-200">
            {evidence.length ? evidence.map((item) => <li key={item}>{item}</li>) : <li>-</li>}
          </ul>
        </section>
        <section>
          <h4 className="font-semibold text-cyan-300">Missing Evidence</h4>
          <ul className="mt-1 list-disc pl-5 text-slate-200">
            {missingEvidence.length ? missingEvidence.map((item) => <li key={item}>{item}</li>) : <li>-</li>}
          </ul>
        </section>
        <section>
          <h4 className="font-semibold text-cyan-300">Confidence</h4>
          <p className="mt-1 text-slate-200">{confidence || "unknown"}</p>
        </section>
        <section>
          <h4 className="font-semibold text-cyan-300">Safe Next Steps</h4>
          <ul className="mt-1 list-disc pl-5 text-slate-200">
            {safeNextSteps.length ? safeNextSteps.map((item) => <li key={item}>{item}</li>) : <li>-</li>}
          </ul>
        </section>
        {rawText ? (
          <section>
            <h4 className="font-semibold text-cyan-300">Rendered Note</h4>
            <pre className="mt-1 whitespace-pre-wrap rounded-lg border border-slate-800 bg-slate-950 p-3 text-xs text-slate-200">
              {rawText}
            </pre>
          </section>
        ) : null}
      </div>
    </Card>
  );
}
