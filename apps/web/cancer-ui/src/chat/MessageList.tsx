import { useEffect, useRef } from "react";
import type { AnyMessage } from "./chatTypes";
import { MessageBubble } from "./MessageBubble";

interface MessageListProps {
  messages: AnyMessage[];
  onApprove: (messageId: string) => void;
  onReject: (messageId: string) => void;
}

export function MessageList({ messages, onApprove, onReject }: MessageListProps) {
  const bottomRef = useRef<HTMLDivElement>(null);

  useEffect(() => {
    bottomRef.current?.scrollIntoView({ behavior: "smooth" });
  }, [messages.length]);

  return (
    <div className="message-list">
      {messages.map((msg) => (
        <MessageBubble key={msg.id} message={msg} onApprove={onApprove} onReject={onReject} />
      ))}
      <div ref={bottomRef} />
    </div>
  );
}
