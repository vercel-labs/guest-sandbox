import { source } from "@/lib/geistdocs/source";
import { renderOgImage } from "@/lib/og-image";
import { project } from "@/lib/site";

export async function GET(
  _request: Request,
  { params }: { params: Promise<{ lang: string; slug?: string[] }> },
) {
  const { lang, slug = [] } = await params;
  if (!slug.length) return renderOgImage(project.headline);
  if (slug[0] !== "docs") return new Response("Not Found", { status: 404 });
  const page = source.getPage(slug.slice(1), lang);
  if (!page) return new Response("Not Found", { status: 404 });
  return renderOgImage(page.data.title ?? project.name);
}
