import { GeistPixelSquare } from "geist/font/pixel";
import Link from "next/link";
import { redirect } from "next/navigation";
import { source } from "@/lib/geistdocs/source";
import { project } from "@/lib/site";

const landingLinks = [
  {
    slug: "quickstart-coding-agent",
    label: "Run a Coding Agent",
    summary: "Boot an isolated microVM and keep real API keys on the host.",
  },
  {
    slug: "vercel-sandbox-sdk",
    label: "Use with @vercel/sandbox",
    summary: "Drive local sandboxes through the same /v3 and /v2 API.",
  },
  {
    slug: "platforms",
    label: "Platforms",
    summary: "Apple Virtualization, rootless Linux KVM, and Windows WHP.",
  },
  {
    slug: "security",
    label: "Security & Credential Binding",
    summary: "Placeholders inside the guest, scoped substitution at egress.",
  },
];

const quickPreview = `npm install --global guest-sandbox
guest-sandbox run --copy . --grant ai-gateway --allowed-domain registry.npmjs.org -- npx -y your-coding-agent`;

export default async function Home() {
  if (project.mode === "docs") redirect("/docs");
  return (
    <main id="main-content" className={`landing ${GeistPixelSquare.variable}`}>
      <div className="landing-hero">
        <div>
          <p className="eyebrow">{project.name} / Vercel Labs</p>
          <h1>{project.headline}</h1>
          <p className="description">{project.description}</p>
          <div className="actions">
            <Link className="primary" href="/docs/quickstart-coding-agent">
              Run a coding agent <span aria-hidden="true">↗</span>
            </Link>
            <Link href="/docs">
              Read the docs <span aria-hidden="true">↗</span>
            </Link>
          </div>
        </div>
        <figure className="terminal">
          <figcaption>
            <span>Local microVM daemon</span>
            <span className="terminal-status">macOS · Linux · Windows</span>
          </figcaption>
          <div className="terminal-body">
            <span className="terminal-prompt" aria-hidden="true">
              &gt;_
            </span>
            <pre>
              <code>{quickPreview}</code>
            </pre>
            <p>
              Real Linux kernel, pure-OCI ext4 rootfs, userspace networking, and
              host-side credential binding, with no Docker Desktop or root
              required.
            </p>
          </div>
          <Link className="terminal-link" href="/docs">
            Getting started <span aria-hidden="true">↗</span>
          </Link>
        </figure>
      </div>
      <nav className="landing-index" aria-label="Explore the documentation">
        {landingLinks
          .filter(({ slug }) => source.getPage([slug]))
          .map(({ slug, label, summary }) => (
            <Link key={slug} href={`/docs/${slug}`}>
              <span>
                {label} <span aria-hidden="true">↗</span>
              </span>
              <span>{summary}</span>
            </Link>
          ))}
      </nav>
    </main>
  );
}
