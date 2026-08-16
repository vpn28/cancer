interface PromptSuggestionsProps {
  onSelect: (text: string) => void;
}

const SUGGESTIONS = [
  { icon: "🔍", label: "Analyze latest artifact", prompt: "Analyze latest artifact" },
  { icon: "💡", label: "Explain latest artifact", prompt: "Explain latest artifact" },
  { icon: "⚠️", label: "Show high-risk functions", prompt: "Show high-risk functions" },
  { icon: "🔬", label: "Run Ghidra analysis", prompt: "Run Ghidra analysis on latest" },
  { icon: "🕸️", label: "Show call graph", prompt: "Show call graph for latest artifact" },
  { icon: "🛡️", label: "Generate AFL harness", prompt: "Generate AFL harness for latest artifact" },
  { icon: "🐛", label: "Create fuzz campaign", prompt: "Create fuzz campaign for latest artifact" },
  { icon: "💥", label: "Show crashes", prompt: "Show crashes" },
  { icon: "📄", label: "Generate report", prompt: "Generate report for latest artifact" },
  { icon: "↔️", label: "Compare two artifacts", prompt: "Compare two artifacts (patch diff)" },
  { icon: "🗺️", label: "Plan next steps", prompt: "What should I do next?" },
  { icon: "⚙️", label: "Show settings", prompt: "Show settings" },
];

export function PromptSuggestions({ onSelect }: PromptSuggestionsProps) {
  return (
    <div className="prompt-suggestions">
      <div className="welcome-header">
        <span className="welcome-icon">♋</span>
        <h1 className="welcome-title">Cancer</h1>
        <p className="welcome-tagline">From binary to evidence-backed vulnerability insight.</p>
      </div>
      <p className="prompt-suggestions-label">Start a research thread:</p>
      <div className="prompt-suggestions-grid">
        {SUGGESTIONS.map((s) => (
          <button key={s.label} className="prompt-suggestion-card" onClick={() => onSelect(s.prompt)}>
            <span className="prompt-suggestion-icon">{s.icon}</span>
            {s.label}
          </button>
        ))}
      </div>
    </div>
  );
}
