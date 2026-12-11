export function TrustBoundaryDiagram() {
  return (
    <figure className="not-prose my-6 overflow-hidden rounded-lg border border-[var(--color-gray-400)] bg-[var(--color-background-200)]">
      <figcaption className="flex flex-wrap items-center justify-between gap-2 border-b border-[var(--color-gray-400)] px-4 py-2.5 font-mono text-xs text-[var(--color-gray-900)]">
        <span>HOST ↔ MICROVM TRUST BOUNDARY</span>
        <span>SCB v0.1 · PLACEHOLDERS ONLY INSIDE GUEST</span>
      </figcaption>

      <div className="space-y-3 p-4">
        <div className="grid gap-3 sm:grid-cols-2">
          <div className="flex min-w-0 flex-col gap-3 rounded-md border border-[var(--color-gray-400)] bg-[var(--color-background-100)] p-4">
            <div className="flex items-center justify-between gap-2">
              <span className="font-mono text-xs font-medium uppercase tracking-wider text-[var(--color-gray-1000)]">
                Your Machine (Host)
              </span>
              <span className="shrink-0 whitespace-nowrap rounded border border-emerald-500/40 bg-emerald-500/10 px-2 py-0.5 font-mono text-[11px] text-emerald-700 dark:text-emerald-300">
                Trusted
              </span>
            </div>
            <div className="space-y-2 font-mono text-xs">
              <div className="rounded border border-[var(--color-gray-400)] bg-[var(--color-background-200)] px-3 py-2">
                <div className="text-[11px] text-[var(--color-gray-900)]">
                  Real secret (never enters VM)
                </div>
                <div className="mt-0.5 break-all text-[var(--color-gray-1000)]">
                  AI_GATEWAY_API_KEY=vck_live_...
                </div>
              </div>
              <div className="rounded border border-[var(--color-gray-400)] bg-[var(--color-background-200)] px-3 py-2">
                <div className="text-[11px] text-[var(--color-gray-900)]">
                  Local checkout (untouched)
                </div>
                <div className="mt-0.5 text-[var(--color-gray-1000)]">
                  ~/Code/my-repo
                </div>
              </div>
              <div className="rounded border border-[var(--color-gray-400)] bg-[var(--color-background-200)] px-3 py-2">
                <div className="text-[11px] text-[var(--color-gray-900)]">
                  guest-sandbox-daemon egress proxy
                </div>
                <div className="mt-0.5 text-[var(--color-gray-1000)]">
                  SNI == Host · slot check · TTL · wire swap
                </div>
              </div>
            </div>
          </div>

          <div className="flex min-w-0 flex-col gap-3 rounded-md border border-[var(--color-gray-400)] bg-[var(--color-background-100)] p-4">
            <div className="flex items-center justify-between gap-2">
              <span className="font-mono text-xs font-medium uppercase tracking-wider text-[var(--color-gray-1000)]">
                Isolated Linux microVM
              </span>
              <span className="shrink-0 whitespace-nowrap rounded border border-amber-500/40 bg-amber-500/10 px-2 py-0.5 font-mono text-[11px] text-amber-700 dark:text-amber-300">
                Untrusted
              </span>
            </div>
            <div className="space-y-2 font-mono text-xs">
              <div className="rounded border border-[var(--color-gray-400)] bg-[var(--color-background-200)] px-3 py-2">
                <div className="text-[11px] text-[var(--color-gray-900)]">
                  Opaque placeholder in guest env
                </div>
                <div className="mt-0.5 break-all text-[var(--color-gray-1000)]">
                  AI_GATEWAY_API_KEY=scb_ph_v1_7f3c...
                </div>
              </div>
              <div className="rounded border border-[var(--color-gray-400)] bg-[var(--color-background-200)] px-3 py-2">
                <div className="text-[11px] text-[var(--color-gray-900)]">
                  Isolated copy (ephemeral ext4)
                </div>
                <div className="mt-0.5 text-[var(--color-gray-1000)]">
                  /vercel/sandbox
                </div>
              </div>
              <div className="rounded border border-[var(--color-gray-400)] bg-[var(--color-background-200)] px-3 py-2">
                <div className="text-[11px] text-[var(--color-gray-900)]">
                  Coding agent + tools (unmodified)
                </div>
                <div className="mt-0.5 text-[var(--color-gray-1000)]">
                  Node 24 · git · no host FS · no host NIC
                </div>
              </div>
            </div>
          </div>
        </div>

        <div className="flex flex-wrap items-center justify-between gap-2 rounded-md border border-[var(--color-gray-400)] bg-[var(--color-background-100)] px-3.5 py-2.5 font-mono text-[11px]">
          <span className="text-[var(--color-gray-900)]">
            <strong className="font-medium text-[var(--color-gray-1000)]">
              --copy .
            </strong>{" "}
            uploads snapshot (no symlinks)
          </span>
          <span className="rounded border border-emerald-500/40 bg-emerald-500/10 px-2 py-0.5 text-emerald-700 dark:text-emerald-300">
            ai-gateway.vercel.sh → real key swapped on wire
          </span>
          <span className="rounded border border-amber-500/40 bg-amber-500/10 px-2 py-0.5 text-amber-700 dark:text-amber-300">
            other hosts → blocked
          </span>
        </div>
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
}: {
  items: { title: string; meta?: string; description: string }[];
  monoTitle?: boolean;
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
                  monoTitle
                    ? "text-xs text-[var(--color-gray-900)]"
                    : "font-mono text-xs text-[var(--color-gray-900)]"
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
