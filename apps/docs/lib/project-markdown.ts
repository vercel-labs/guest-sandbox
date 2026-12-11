import { cliHelp, installationContent } from "./installation";
import { project } from "./site";

export async function projectMarkdown(
  markdown: string,
  { page }: { page: { slugs: string[] } },
) {
  const slug = page.slugs.join("/");
  let content = "";
  if (!page.slugs.length) content = project.description;
  if (slug === "usage") content = `\`\`\`sh\n${cliHelp}\n\`\`\``;
  if (slug === "installation") {
    const installation = await installationContent();
    content = installation.message;
    if (installation.command)
      content += `\n\n\`\`\`sh\n${installation.command}\n\`\`\``;
  }
  if (!content) return markdown;
  if (slug === "installation" || slug === "usage") {
    const firstSection = markdown.indexOf("\n## ");
    if (firstSection !== -1) {
      const nextSection = markdown.indexOf("\n## ", firstSection + 1);
      const insertion = nextSection === -1 ? markdown.length : nextSection;
      return `${markdown.slice(0, insertion).trimEnd()}\n\n${content}\n\n${markdown.slice(insertion).trimStart()}`;
    }
  }
  const frontmatterEnd = markdown.startsWith("---\n")
    ? markdown.indexOf("\n---\n", 4) + 5
    : 0;
  return `${markdown.slice(0, frontmatterEnd)}\n\n${content}\n\n${markdown.slice(frontmatterEnd)}`;
}
