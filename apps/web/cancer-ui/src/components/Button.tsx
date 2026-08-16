import type { ButtonHTMLAttributes, PropsWithChildren } from "react";

type ButtonVariant = "primary" | "secondary" | "danger";

interface ButtonProps extends ButtonHTMLAttributes<HTMLButtonElement> {
  variant?: ButtonVariant;
}

export function Button({ variant = "primary", className = "", children, ...props }: PropsWithChildren<ButtonProps>) {
  const variants: Record<ButtonVariant, string> = {
    primary: "bg-cyan-500/20 text-cyan-200 border-cyan-500/40 hover:bg-cyan-500/30",
    secondary: "bg-slate-800 text-slate-200 border-slate-700 hover:bg-slate-700",
    danger: "bg-red-500/20 text-red-200 border-red-500/40 hover:bg-red-500/30",
  };

  return (
    <button
      {...props}
      className={`rounded-md border px-3 py-2 text-sm font-medium transition disabled:opacity-50 ${variants[variant]} ${className}`}
    >
      {children}
    </button>
  );
}
