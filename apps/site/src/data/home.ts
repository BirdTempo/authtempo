/**
 * The links of the section "In depth" of the home (brand spec 9, amended
 * 2026-12-11): one link and one line for each of the two pages. The home
 * keeps the quiet voice, so each line states what the reader can do.
 */
const DEPTH: readonly { href: "/agents/" | "/post-quantum/"; label: string; line: string }[] = [
  {
    href: "/agents/",
    label: "Agents",
    line: "Give an AI agent a narrow grant with a budget, and let the person approve one action.",
  },
  {
    href: "/post-quantum/",
    label: "Post-quantum",
    line: "Sign the JWTs of core with ML-DSA-44, and read the key agreement of your host and of each outbound host that the check can name.",
  },
];

/**
 * The copy of the home page and the root layout (brand spec 2 and 9). Every
 * string here is Simplified Technical English, and check-terms and
 * check-sentences read it through scripts/lib/home-prose.ts (Task 9).
 */
export const HOME = {
  title: "authtempo",
  description:
    "Auth that keeps its own time. One Worker, your database, every limit enforced by code you own.",
  headline: "Auth that keeps its own time.",
  lede: "One Worker, your database, every limit enforced by code you own.",
  claims: ["Owned, not rented.", "Built for the edge.", "Security you can read."],
  cta: "Read the docs",
  /** The heading of the stacks of `authtempo init` (spec 24 item 2; plan 11b Task 5). */
  start: "Start",
  /** The sentence before the one-line prompt of the section Start, and the link after it (plan "agent docs and quickstarts" Task 6). */
  agentLine: "Or give this line to your coding agent.",
  agentLink: "Start with your coding agent",
  featuresTitle: "Every piece, drawn to one grid.",
  /** The heading of the section after Features, and its two links (brand spec 9, amended 2026-12-11). */
  inDepth: "In depth",
  depth: DEPTH,
  /** The heading and the one link of the section Try it (plan 11b Task 12). */
  tryIt: "Try it",
  tryItLink: "Try each sign-in method in the demo",
  numbers: { routes: "routes", vendors: "vendors in the path" },
  skip: "Skip to the content",
  noLicense: "the license is not set yet",
} as const;
