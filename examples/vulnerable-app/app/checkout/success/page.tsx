// Demo fixture: upgrades a user straight from a success URL parameter without checking Stripe.
export default async function SuccessPage({
  searchParams,
}: {
  searchParams: { paid?: string; userId?: string };
}) {
  if (searchParams.paid === "true") {
    await (globalThis as any).supabase
      .from("profiles")
      .update({ plan: "pro" })
      .eq("id", searchParams.userId);
  }
  return "Thanks for upgrading!";
}
