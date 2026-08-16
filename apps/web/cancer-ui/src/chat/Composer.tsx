import { useEffect, useRef, useState } from "react";

const SLASH_HINTS = [
  "/analyze latest",
  "/explain latest",
  "/functions latest",
  "/ghidra latest",
  "/graph latest",
  "/harness latest afl",
  "/fuzz status",
  "/crashes",
  "/report latest",
  "/diff list",
  "/agent latest",
  "/settings",
  "/help",
];

interface ComposerProps {
  onSend: (text: string) => void;
  disabled?: boolean;
}

export function Composer({ onSend, disabled }: ComposerProps) {
  const [value, setValue] = useState("");
  const [hints, setHints] = useState<string[]>([]);
  const textareaRef = useRef<HTMLTextAreaElement>(null);

  // Auto-resize textarea as content grows
  useEffect(() => {
    const el = textareaRef.current;
    if (!el) return;
    el.style.height = "auto";
    el.style.height = `${Math.min(el.scrollHeight, 160)}px`;
  }, [value]);

  const handleChange = (e: React.ChangeEvent<HTMLTextAreaElement>) => {
    const v = e.target.value;
    setValue(v);

    // Show slash command hints
    if (v.startsWith("/")) {
      const matches = SLASH_HINTS.filter((h) => h.startsWith(v));
      setHints(matches.slice(0, 6));
    } else {
      setHints([]);
    }
  };

  const submit = () => {
    const text = value.trim();
    if (!text || disabled) return;
    setValue("");
    setHints([]);
    onSend(text);
  };

  const handleKeyDown = (e: React.KeyboardEvent<HTMLTextAreaElement>) => {
    if (e.key === "Enter" && !e.shiftKey) {
      e.preventDefault();
      submit();
    }
  };

  const applyHint = (hint: string) => {
    setValue(hint + " ");
    setHints([]);
    textareaRef.current?.focus();
  };

  return (
    <div className="composer-wrap">
      {hints.length > 0 && (
        <div className="composer-hints">
          {hints.map((h) => (
            <button key={h} className="composer-hint-item" onClick={() => applyHint(h)}>
              {h}
            </button>
          ))}
        </div>
      )}
      <div className="composer-bar">
        <textarea
          ref={textareaRef}
          className="composer-input"
          rows={1}
          placeholder="Ask Cancer… or type / for commands"
          value={value}
          onChange={handleChange}
          onKeyDown={handleKeyDown}
          disabled={disabled}
        />
        <button className="composer-send" onClick={submit} disabled={disabled || !value.trim()}>
          ↑
        </button>
      </div>
      <p className="composer-hint-text">Enter to send · Shift+Enter for newline · / for commands</p>
    </div>
  );
}
