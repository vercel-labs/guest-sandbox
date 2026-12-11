const BOUNDARY_ROWS = [
  {
    label: "Credentials",
    hostTitle: "Real key stays on host",
    hostCode: "AI_GATEWAY_API_KEY=vck_live_…",
    guestTitle: "Opaque placeholder only",
    guestCode: "AI_GATEWAY_API_KEY=scb_ph_v1_…",
  },
  {
    label: "Files",
    hostTitle: "Local checkout untouched",
    hostCode: "~/Code/my-repo",
    guestTitle: "Disposable copy (--copy .)",
    guestCode: "/vercel/sandbox",
  },
  {
    label: "Network",
    hostTitle: "Egress proxy enforces policy",
    hostCode: "ai-gateway.vercel.sh → swap · others → block",
    guestTitle: "No host NIC or direct access",
    guestCode: "Unmodified agent (Node 24, git)",
  },
];

export function TrustBoundaryDiagram() {
  return (
    <figure className="not-prose my-6 overflow-hidden rounded-lg border border-[var(--color-gray-400)] bg-[var(--color-background-100)]">
      <div className="grid grid-cols-1 divide-y divide-[var(--color-gray-400)] border-b border-[var(--color-gray-400)] bg-[var(--color-background-200)] sm:grid-cols-[120px_1fr_1fr] sm:divide-x sm:divide-y-0">
        <div className="hidden items-center px-3.5 py-2.5 text-[11px] font-medium uppercase tracking-wider text-[var(--color-gray-900)] sm:flex">
          Boundary
        </div>
        <div className="flex items-center justify-between gap-2 px-4 py-2.5">
          <span className="text-xs font-semibold tracking-tight text-[var(--color-gray-1000)]">
            Your Machine (Host)
          </span>
          <span className="shrink-0 whitespace-nowrap rounded-full border border-emerald-500/40 bg-emerald-500/10 px-2 py-0.5 font-mono text-[11px] text-emerald-700 dark:text-emerald-300">
            Trusted
          </span>
        </div>
        <div className="flex items-center justify-between gap-2 px-4 py-2.5">
          <span className="text-xs font-semibold tracking-tight text-[var(--color-gray-1000)]">
            Isolated Linux microVM
          </span>
          <span className="shrink-0 whitespace-nowrap rounded-full border border-amber-500/40 bg-amber-500/10 px-2 py-0.5 font-mono text-[11px] text-amber-700 dark:text-amber-300">
            Untrusted
          </span>
        </div>
      </div>

      <div className="divide-y divide-[var(--color-gray-400)]">
        {BOUNDARY_ROWS.map((row) => (
          <div
            key={row.label}
            className="grid grid-cols-1 divide-y divide-[var(--color-gray-400)] sm:grid-cols-[120px_1fr_1fr] sm:divide-x sm:divide-y-0"
          >
            <div className="flex items-center bg-[var(--color-background-200)]/60 px-3.5 py-2 text-[11px] font-medium uppercase tracking-wider text-[var(--color-gray-900)] sm:py-3.5">
              {row.label}
            </div>
            <div className="min-w-0 px-4 py-3.5">
              <div className="text-sm font-medium text-[var(--color-gray-1000)]">
                {row.hostTitle}
              </div>
              <div className="mt-1 break-all font-mono text-xs text-[var(--color-gray-900)]">
                {row.hostCode}
              </div>
            </div>
            <div className="min-w-0 px-4 py-3.5">
              <div className="text-sm font-medium text-[var(--color-gray-1000)]">
                {row.guestTitle}
              </div>
              <div className="mt-1 break-all font-mono text-xs text-[var(--color-gray-900)]">
                {row.guestCode}
              </div>
            </div>
          </div>
        ))}
      </div>
    </figure>
  );
}

export function TerminalPreview({
  title,
  badge,
  lines,
}: {
  title: string;
  badge?: string;
  lines: { kind?: "cmd" | "ok" | "dim" | "out"; text: string }[];
}) {
  return (
    <figure className="not-prose my-6 overflow-hidden rounded-lg border border-[var(--color-gray-400)] bg-[var(--color-background-200)]">
      <figcaption className="flex items-center justify-between gap-4 border-b border-[var(--color-gray-400)] px-4 py-2.5 font-mono text-xs text-[var(--color-gray-900)]">
        <span className="flex items-center gap-2">
          <span aria-hidden="true" className="flex gap-1.5">
            <span className="inline-block h-2.5 w-2.5 rounded-full bg-[var(--color-gray-400)]" />
            <span className="inline-block h-2.5 w-2.5 rounded-full bg-[var(--color-gray-400)]" />
            <span className="inline-block h-2.5 w-2.5 rounded-full bg-[var(--color-gray-400)]" />
          </span>
          <span>{title}</span>
        </span>
        {badge && <span>{badge}</span>}
      </figcaption>
      <div className="overflow-x-auto bg-[var(--color-background-100)] p-4 font-mono text-xs leading-relaxed whitespace-pre">
        {lines.map((line, i) => {
          const cls =
            line.kind === "cmd"
              ? "font-medium text-[var(--color-gray-1000)]"
              : line.kind === "ok"
                ? "text-emerald-700 dark:text-emerald-400"
                : line.kind === "dim"
                  ? "text-[var(--color-gray-900)]"
                  : "text-[var(--color-gray-1000)]";
          return (
            <div key={i} className={cls}>
              {line.text}
            </div>
          );
        })}
      </div>
    </figure>
  );
}

export function ReferenceList({
  items,
  monoTitle = false,
  monoMeta = false,
}: {
  items: { title: string; meta?: string; description: string }[];
  monoTitle?: boolean;
  monoMeta?: boolean;
}) {
  return (
    <dl className="not-prose my-6 divide-y divide-[var(--color-gray-400)] rounded-lg border border-[var(--color-gray-400)] bg-[var(--color-background-100)]">
      {items.map((item) => (
        <div key={item.title} className="px-4 py-3.5">
          <div className="flex flex-wrap items-baseline justify-between gap-x-4 gap-y-1">
            <dt
              className={
                monoTitle
                  ? "font-mono text-[13px] font-medium text-[var(--color-gray-1000)]"
                  : "text-sm font-medium text-[var(--color-gray-1000)]"
              }
            >
              {item.title}
            </dt>
            {item.meta && (
              <span
                className={
                  monoMeta || !monoTitle
                    ? "font-mono text-xs text-[var(--color-gray-900)]"
                    : "text-xs text-[var(--color-gray-900)]"
                }
              >
                {item.meta}
              </span>
            )}
          </div>
          <dd className="mt-1 text-sm leading-relaxed text-[var(--color-gray-900)]">
            {item.description}
          </dd>
        </div>
      ))}
    </dl>
  );
}
