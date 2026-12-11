import { createLlmsRoute } from "@vercel/geistdocs/routes/llms";
import { geistdocsSource } from "@/lib/geistdocs/source";
import { projectMarkdown } from "@/lib/project-markdown";

export const { GET } = createLlmsRoute({
  sources: [geistdocsSource],
  transform: projectMarkdown,
});
