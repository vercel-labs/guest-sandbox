import { createDocsMarkdownRoute } from "@vercel/geistdocs/routes/llms";
import { geistdocsSource } from "@/lib/geistdocs/source";
import { projectMarkdown } from "@/lib/project-markdown";

export const { GET, generateStaticParams } = createDocsMarkdownRoute({
  sources: [geistdocsSource],
  transform: projectMarkdown,
});
