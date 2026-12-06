import React from "react";

/** Title row shared by every account and workspace page. */
export function PageHeader({
  title,
  subtitle,
  actions,
}: {
  title: string;
  subtitle?: string;
  actions?: React.ReactNode;
}) {
  return (
    <div className="mb-8 flex flex-wrap items-end justify-between gap-4">
      <div className="min-w-0">
        <h1 className="text-2xl font-bold tracking-[-0.02em] text-fg">{title}</h1>
        {subtitle && <p className="mt-1.5 max-w-2xl text-sm text-fg-muted">{subtitle}</p>}
      </div>
      {actions && <div className="flex shrink-0 items-center gap-2">{actions}</div>}
    </div>
  );
}

/** Two- or three-way segmented switch used for tabs inside a page. */
export function Segmented<T extends string>({
  value,
  options,
  onChange,
}: {
  value: T;
  options: { value: T; label: string }[];
  onChange: (value: T) => void;
}) {
  return (
    <div role="tablist" className="inline-flex rounded-lg border border-line bg-surface-sunken p-0.5 text-xs">
      {options.map((o) => (
        <button
          key={o.value}
          role="tab"
          type="button"
          aria-selected={value === o.value}
          onClick={() => onChange(o.value)}
          className={
            value === o.value
              ? "rounded-md bg-surface-raised px-3 py-1.5 font-semibold text-fg"
              : "rounded-md px-3 py-1.5 font-medium text-fg-subtle hover:text-fg"
          }
        >
          {o.label}
        </button>
      ))}
    </div>
  );
}
