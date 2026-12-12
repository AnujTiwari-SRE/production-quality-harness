export async function POST(req) {
  const body = await req.json();
  await prisma.item.create({ data: body });
  return Response.json({ ok: true });
}
