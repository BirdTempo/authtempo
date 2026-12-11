import type { APIRoute } from "astro";
import { robotsText } from "../data/crawlers.ts";

// robots.txt of the site (site update Task 5). The static build writes
// dist/robots.txt from the data, and check-robots reads that file.
export const GET: APIRoute = () =>
  new Response(robotsText(), { headers: { "Content-Type": "text/plain; charset=utf-8" } });
