import { Resend } from "resend";

const resend = new Resend(process.env.RESEND_API_KEY);

// Demo fixture: open email relay with no auth where caller picks recipient and message.
export async function POST(req: Request) {
  const { to, subject, html } = await req.json();
  await resend.emails.send({
    from: "no-reply@example.com",
    to,
    subject,
    html,
  });
  return Response.json({ sent: true });
}
