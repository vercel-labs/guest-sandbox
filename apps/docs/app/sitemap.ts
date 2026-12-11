import type { MetadataRoute } from "next";
import { source } from "@/lib/geistdocs/source";
import { canonical } from "@/lib/site";

export default function sitemap(): MetadataRoute.Sitemap {
  return [
    { url: canonical("/") },
    ...source.getPages("en").map((page) => ({ url: canonical(page.url) })),
  ];
}
