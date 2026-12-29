import Stripe from "stripe";

const stripe = new Stripe(process.env.STRIPE_SECRET_KEY!);

// Demo fixture: broken Stripe webhook combining empty secret, unpaid fulfillment, and missing dedup.
export async function POST(req: Request) {
  const raw = await req.text();
  const sig = req.headers.get("stripe-signature")!;
  const secret = process.env.STRIPE_WEBHOOK_SECRET ?? "";
  const event = stripe.webhooks.constructEvent(raw, sig, secret);

  if (event.type === "checkout.session.completed") {
    const session = event.data.object as any;
    await (globalThis as any).supabase.rpc("add_credits", {
      user_id: session.metadata.userId,
      amount: 500,
    });
  }

  return Response.json({ received: true });
}
