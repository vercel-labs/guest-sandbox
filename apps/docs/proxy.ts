import { createProxy } from "@vercel/geistdocs/proxy";
import {
  type NextFetchEvent,
  type NextRequest,
  NextResponse,
} from "next/server";
import { config as geistdocsConfig } from "@/lib/geistdocs/config";

const geistdocsProxy = createProxy({ config: geistdocsConfig });

export default function proxy(request: NextRequest, event: NextFetchEvent) {
  try {
    decodeURIComponent(request.nextUrl.pathname);
  } catch (error) {
    if (!(error instanceof URIError)) {
      throw error;
    }
    return new NextResponse("Not Found", { status: 404 });
  }
  return geistdocsProxy(request, event);
}

export const config = {
  matcher: [
    "/((?!api(?:/|$)|_next/static|_next/image|icon.svg|favicon.ico|sitemap.xml|robots.txt).*)",
  ],
};
