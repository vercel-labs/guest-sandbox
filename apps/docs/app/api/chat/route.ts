import { createChatRoute } from "@vercel/geistdocs/routes/chat";
import { config } from "@/lib/geistdocs/config";
import { geistdocsSource } from "@/lib/geistdocs/source";

const chat = createChatRoute({ config, source: geistdocsSource });

export const maxDuration = 60;

export async function POST(request: Request) {
  if (!process.env.AI_GATEWAY_API_KEY && !process.env.VERCEL_OIDC_TOKEN) {
    return new Response(
      "Ask AI is not available yet. Please use documentation search for now.",
      { status: 503 },
    );
  }
  return chat.POST(request);
}
