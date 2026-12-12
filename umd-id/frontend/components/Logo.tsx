import React from "react";
import { cn } from "@/lib/utils";

/**
 * UMD ID mark: four scan brackets framing a solid core —
 * a face being verified, reduced to geometry.
 */
export function LogoMark({ className }: { className?: string }) {
  return (
    <svg
      viewBox="0 0 24 24"
      fill="none"
      aria-hidden="true"
      className={cn("h-6 w-6", className)}
    >
      <path
        d="M3 8V5.5A2.5 2.5 0 0 1 5.5 3H8M16 3h2.5A2.5 2.5 0 0 1 21 5.5V8M21 16v2.5a2.5 2.5 0 0 1-2.5 2.5H16M8 21H5.5A2.5 2.5 0 0 1 3 18.5V16"
        stroke="currentColor"
        strokeWidth="2"
        strokeLinecap="round"
      />
      <rect x="8" y="8" width="8" height="8" rx="2.25" fill="#f36522" />
    </svg>
  );
}

export function Logo({ className, compact = false }: { className?: string; compact?: boolean }) {
  return (
    <span className={cn("inline-flex items-center gap-2 text-fg", className)}>
      <LogoMark />
      {!compact && (
        <span className="display whitespace-nowrap text-[17px] font-bold leading-none tracking-[-0.03em]">UMD ID</span>
      )}
    </span>
  );
}
