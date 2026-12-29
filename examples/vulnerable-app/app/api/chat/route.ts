import { openai } from "@ai-sdk/openai";
import { streamText } from "ai";

// Demo fixture: no auth check and lets the caller pick any AI model.
export async function POST(req: Request) {
  const { model, messages } = await req.json();
  const result = streamText({
    model: openai(model),
    messages,
  });
  return result.toDataStreamResponse();
}
