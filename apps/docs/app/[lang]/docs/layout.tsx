import { GeistdocsDocsLayout } from "@vercel/geistdocs/layout";
import type { ReactNode } from "react";
import { config } from "@/lib/geistdocs/config";
import { source } from "@/lib/geistdocs/source";

export default async function Layout({
  children,
  params,
}: {
  children: ReactNode;
  params: Promise<{ lang: string }>;
}) {
  const { lang } = await params;
  return (
    <GeistdocsDocsLayout config={config} tree={source.getPageTree(lang)}>
      {children}
    </GeistdocsDocsLayout>
  );
}
