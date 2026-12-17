import { defineConfig } from "@vercel/geistdocs/config";
import { project } from "../site";

const [owner, repo] = project.repository.split("/");
export const config = defineConfig({
  title: project.name,
  siteUrl: project.siteUrl,
  defaultLanguage: "en",
  translations: { en: { displayName: "English" } },
  logo: <span className="font-medium tracking-tight">{project.name}</span>,
  logoHref: "/",
  navbarVariant: "oss",
  navbarBrand: "labs",
  github: {
    owner,
    repo,
    branch: "main",
    editPath: "apps/docs/content/docs/{path}",
  },
  content: [
    { id: "docs", label: "Documentation", dir: "content/docs", route: "/docs" },
  ],
  nav: [
    { label: "Docs", href: "/docs" },
    { label: "Run a Coding Agent", href: "/docs/quickstart-coding-agent" },
    { label: "Platforms", href: "/docs/platforms" },
    { label: "CLI & Daemon", href: "/docs/cli-reference" },
  ],
  ai: {
    enabled: false,
    retrieval: "local",
    prompt: `Answer questions about ${project.name} using its documentation. Link to the relevant pages and say when the documentation does not contain an answer.`,
    suggestions: [
      "How do I run a coding agent in a guest-sandbox?",
      "How do I point @vercel/sandbox at a local daemon?",
      "What are the host requirements on macOS, Linux, and Windows?",
      "How does credential binding keep API keys out of the VM?",
    ],
  },
  feedback: { enabled: false },
  language: { enabled: false },
  search: { enabled: true },
  webmcp: { enabled: true },
  pageActions: {
    askAI: false,
    openInChat: false,
    editSource: project.sourceVisibility === "public",
  },
  agent: {
    product: {
      name: project.name,
      description: project.description,
      category: "Local microVM sandbox runtime",
    },
  },
});
