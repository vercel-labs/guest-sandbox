export function TrustBoundaryDiagram() {
  return (
    <figure className="my-6 overflow-hidden rounded-lg border border-[var(--color-gray-400)] bg-[var(--color-background-200)]">
      <figcaption className="flex flex-wrap items-center justify-between gap-2 border-b border-[var(--color-gray-400)] px-4 py-2.5 font-mono text-xs text-[var(--color-gray-900)]">
        <span>HOST ↔ MICROVM TRUST BOUNDARY</span>
        <span>SCB v0.1 · PLACEHOLDERS ONLY INSIDE GUEST</span>
      </figcaption>

      <div className="grid gap-4 p-4 md:grid-cols-[1fr_auto_1fr] md:items-stretch">
        <div className="flex flex-col gap-3 rounded-md border border-[var(--color-gray-400)] bg-[var(--color-background-100)] p-4">
          <div className="flex items-center justify-between gap-2">
            <span className="font-mono text-xs font-medium uppercase tracking-wider text-[var(--color-gray-1000)]">
              Your Machine (Host)
            </span>
            <span className="rounded border border-emerald-500/40 bg-emerald-500/10 px-2 py-0.5 font-mono text-[11px] text-emerald-700 dark:text-emerald-300">
              Trusted
            </span>
          </div>
          <div className="space-y-2 font-mono text-xs">
            <div className="rounded border border-[var(--color-gray-400)] bg-[var(--color-background-200)] px-3 py-2">
              <div className="text-[11px] text-[var(--color-gray-900)]">
                Real secret (never enters VM)
              </div>
              <div className="mt-0.5 truncate text-[var(--color-gray-1000)]">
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
                SNI == Host · slot check · TTL · swap on wire
              </div>
            </div>
          </div>
        </div>

        <div className="flex flex-row items-center justify-center gap-2 py-1 font-mono text-[11px] text-[var(--color-gray-900)] md:flex-col md:px-1">
          <span className="rounded border border-[var(--color-gray-400)] bg-[var(--color-background-100)] px-2 py-1">
            --copy . →
          </span>
          <span className="rounded border border-emerald-500/40 bg-emerald-500/10 px-2 py-1 text-emerald-700 dark:text-emerald-300">
            ← HTTPS + placeholder
          </span>
          <span className="rounded border border-amber-500/40 bg-amber-500/10 px-2 py-1 text-amber-700 dark:text-amber-300">
            other hosts blocked
          </span>
        </div>

        <div className="flex flex-col gap-3 rounded-md border border-[var(--color-gray-400)] bg-[var(--color-background-100)] p-4">
          <div className="flex items-center justify-between gap-2">
            <span className="font-mono text-xs font-medium uppercase tracking-wider text-[var(--color-gray-1000)]">
              Isolated Linux microVM
            </span>
            <span className="rounded border border-amber-500/40 bg-amber-500/10 px-2 py-0.5 font-mono text-[11px] text-amber-700 dark:text-amber-300">
              Untrusted
            </span>
          </div>
          <div className="space-y-2 font-mono text-xs">
            <div className="rounded border border-[var(--color-gray-400)] bg-[var(--color-background-200)] px-3 py-2">
              <div className="text-[11px] text-[var(--color-gray-900)]">
                Opaque placeholder in guest env
              </div>
              <div className="mt-0.5 truncate text-[var(--color-gray-1000)]">
                AI_GATEWAY_API_KEY=scb_ph_v1_7f3c9a...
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
    <figure className="my-6 overflow-hidden rounded-lg border border-[var(--color-gray-400)] bg-[var(--color-background-200)]">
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
      <pre className="m-0 overflow-x-auto bg-[var(--color-background-100)] p-4 font-mono text-xs leading-relaxed">
        <code>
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
              <span key={i} className={`block ${cls}`}>
                {line.text}
              </span>
            );
          })}
        </code>
      </pre>
    </figure>
  );
}
