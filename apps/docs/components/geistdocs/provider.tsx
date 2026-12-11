"use client";

import { GeistdocsProvider } from "@vercel/geistdocs/layout";
import type { ReactNode } from "react";
import { config } from "@/lib/geistdocs/config";

export function DocsProvider({
  children,
  lang,
}: {
  children: ReactNode;
  lang: string;
}) {
  return (
    <GeistdocsProvider
      config={config}
      lang={lang}
      theme={{ defaultTheme: "system", enableSystem: true }}
    >
      {children}
    </GeistdocsProvider>
  );
}
