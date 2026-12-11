import { MobileDocsBar } from "@vercel/geistdocs/mobile-docs-bar";
import { createDocsPage } from "@vercel/geistdocs/pages/docs";
import { getMDXComponents } from "@/components/geistdocs/mdx-components";
import { config } from "@/lib/geistdocs/config";
import { geistdocsSource } from "@/lib/geistdocs/source";
import { metadata } from "@/lib/site";

const page = createDocsPage({
  config,
  source: geistdocsSource,
  mdx: ({ link }) => getMDXComponents({ a: link }),
  getMarkdownUrl: ({ page }) => `${page.url}.md`,
  renderTop: ({ data }) => (
    <>
      <span id="main-content" tabIndex={-1} className="sr-only">
        Documentation content
      </span>
      <MobileDocsBar toc={data.toc} />
    </>
  ),
});

export default page.Page;
export const generateStaticParams = page.generateStaticParams;
export async function generateMetadata({
  params,
}: {
  params: Promise<{ lang: string; slug?: string[] }>;
}) {
  const { lang, slug = [] } = await params;
  const entry = geistdocsSource.source.getPage(slug, lang);
  return entry
    ? metadata(
        `/docs${slug.length ? `/${slug.join("/")}` : ""}`,
        entry.data.title ?? "Documentation",
        entry.data.description,
      )
    : {};
}
