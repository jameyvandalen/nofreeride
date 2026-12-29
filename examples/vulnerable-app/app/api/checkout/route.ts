import Stripe from "stripe";

const stripe = new Stripe(process.env.STRIPE_SECRET_KEY!);

// Demo fixture: trusts client-supplied customerId and checkout amount directly.
export async function POST(req: Request) {
  const { customerId, amount } = await req.json();

  const session = await stripe.checkout.sessions.create({
    mode: "payment",
    customer: customerId,
    line_items: [
      {
        price_data: {
          currency: "usd",
          unit_amount: amount * 100,
          product_data: { name: "Credit Pack" },
        },
        quantity: 1,
      },
    ],
    success_url: "https://example.com/checkout/success?paid=true",
  });

  return Response.json({ url: session.url });
}
