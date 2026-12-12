export async function POST(req) {
  const event = await req.json();
  if (event.type === 'checkout.session.completed') { await markPaid(event); }
  return Response.json({ ok: true });
}
