import { Footer } from "@vercel/geistdocs/footer";
import { Navbar } from "@vercel/geistdocs/navbar";
import { GeistMono } from "geist/font/mono";
import { GeistSans } from "geist/font/sans";
import type { Metadata } from "next";
import { notFound } from "next/navigation";
import type { ReactNode } from "react";
import { FloatingAskAI } from "@/components/floating-ask-ai";
import { DocsProvider } from "@/components/geistdocs/provider";
import { config } from "@/lib/geistdocs/config";
import { metadata as pageMetadata, project, siteUrl } from "@/lib/site";
import "../global.css";

export const metadata: Metadata = {
  ...pageMetadata("/", project.headline),
  metadataBase: new URL(siteUrl),
};
export const generateStaticParams = () => [{ lang: "en" }];

export default async function Layout({
  children,
  params,
}: {
  children: ReactNode;
  params: Promise<{ lang: string }>;
}) {
  const { lang } = await params;
  if (lang !== "en") notFound();
  return (
    <html
      lang={lang}
      suppressHydrationWarning
      className={`${GeistSans.variable} ${GeistMono.variable}`}
    >
      <body>
        <a className="skip-link" href="#main-content">
          Skip to content
        </a>
        <DocsProvider lang={lang}>
          <Navbar config={config} />
          {children}
          <Footer />
          <FloatingAskAI />
        </DocsProvider>
      </body>
    </html>
  );
}
