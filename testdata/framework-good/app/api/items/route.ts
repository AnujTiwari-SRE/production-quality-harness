export async function POST(req) {
  const session = await auth();
  if (!session) return new Response('unauthorized', { status: 401 });
  await prisma.item.create({ data: { owner: session.user.id } });
  return Response.json({ ok: true });
}
