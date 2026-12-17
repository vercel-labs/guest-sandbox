export async function POST() {
  return new Response(
    "Ask AI is disabled on this documentation site. Please use documentation search instead.",
    { status: 503 },
  );
}
