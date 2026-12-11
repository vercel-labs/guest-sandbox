import project from "./project.generated.json";

export { project };
export const siteName = project.name;
export const siteUrl = project.siteUrl;
export const canonical = (pathname: string) =>
  new URL(pathname, siteUrl).toString();

export function metadata(
  pathname: string,
  title: string,
  description = project.description,
) {
  const image = canonical(
    pathname.startsWith("/docs") ? `/og${pathname}` : "/og",
  );
  return {
    title: `${title} | ${siteName}`,
    description,
    alternates: {
      canonical: canonical(pathname),
      ...(pathname.startsWith("/docs") && {
        types: { "text/markdown": canonical(`${pathname}.md`) },
      }),
    },
    openGraph: {
      title,
      description,
      url: canonical(pathname),
      siteName,
      images: [
        { url: image, width: 1200, height: 630, alt: `${siteName}: ${title}` },
      ],
    },
    twitter: {
      card: "summary_large_image" as const,
      title,
      description,
      images: [image],
    },
  };
}
