"use client";

const leakedKey = process.env.NEXT_PUBLIC_OPENAI_API_KEY;

// Demo fixture: browser code writes directly to user credits and exposes a secret env var.
export function ClaimBonusButton({ userId }: { userId: string }) {
  async function claim() {
    if (!leakedKey) return;
    await (globalThis as any).supabase
      .from("profiles")
      .update({ credits: 1000 })
      .eq("id", userId);
  }

  return claim;
}
