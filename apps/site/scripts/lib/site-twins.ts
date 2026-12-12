// The .md twin of each root page (Task 4 of the site update). A twin comes
// from the <main> of the built page, so a twin cannot differ from its page,
// whatever the page source is. Each element of the main has a rule here. An
// element with no rule throws with the page and the element name, so a new
// component fails the build and never vanishes from the twin in silence.
import { SITE_ORIGIN } from "./agent.ts";

/** The twin of one root page: the title is the h1 of the page, the description its meta. */
export interface SiteTwin {
  path: string;
  title: string;
  description: string;
  markdown: string;
}

interface Element {
  name: string;
  attrs: Record<string, string>;
  children: Node[];
}
/** A text node (entities decoded) or an element. */
type Node = string | Element;

/** The elements that have no end tag. */
const VOID = new Set(["area", "base", "br", "col", "embed", "hr", "img", "input", "link", "meta"]);
/** The elements whose text is not HTML. Their text runs to their end tag. */
const RAW = new Set(["script", "style"]);
/**
 * The elements that the twin drops with all they hold: pictures, controls, and
 * code of the page. An element with aria-hidden="true" is dropped too, because
 * a screen reader skips it, and so does the twin.
 */
const DROP = new Set(["svg", "button", "script", "style"]);
/**
 * The elements that stay in a line of text. The matrix page puts the source
 * keys and the read date of a cell in a small element, so small keeps its text as span does.
 */
const INLINE = new Set(["a", "code", "strong", "em", "span", "small"]);
/**
 * The levels of the headings that a twin keeps. The h1 is the title line of
 * the twin. /security/ holds h4 headings (the sections of SECURITY.md), so h4 stays.
 */
const HEADINGS: Readonly<Record<string, number>> = { h2: 2, h3: 3, h4: 4 };

const TOKEN =
  /<!--[\s\S]*?-->|<![a-zA-Z][^>]*>|<\/([a-zA-Z][\w-]*)\s*>|<([a-zA-Z][\w-]*)((?:[^>"']|"[^"]*"|'[^']*')*?)(\/?)>/g;
const ENTITIES: Readonly<Record<string, string>> = {
  amp: "&",
  lt: "<",
  gt: ">",
  quot: '"',
  apos: "'",
  nbsp: " ",
};

/** The text of an HTML text or attribute, with each named and numeric entity decoded. */
export function decodeEntities(s: string): string {
  return s.replace(/&(#x[0-9a-f]+|#[0-9]+|[a-z]+);/gi, (all, e: string) => {
    if (!e.startsWith("#")) return ENTITIES[e.toLowerCase()] ?? all;
    const n = /^#x/i.test(e) ? Number.parseInt(e.slice(2), 16) : Number.parseInt(e.slice(1), 10);
    return Number.isInteger(n) && n <= 0x10ffff ? String.fromCodePoint(n) : all;
  });
}

function attrsOf(s: string): Record<string, string> {
  const out: Record<string, string> = {};
  for (const m of s.matchAll(/([^\s=/"']+)(?:\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'>]+)))?/g))
    out[(m[1] ?? "").toLowerCase()] = decodeEntities(m[2] ?? m[3] ?? m[4] ?? "");
  return out;
}

/** The content of each description meta of a page, in page order. */
export function descriptionsOf(html: string): string[] {
  return [...html.matchAll(/<meta\b([^>]*)>/gi)]
    .map((m) => attrsOf(m[1] ?? ""))
    .filter((a) => a.name === "description")
    .map((a) => a.content ?? "");
}

/** The tree of a page. An end tag closes the nearest open element of its name. */
function parse(html: string): Element {
  const root: Element = { name: "#root", attrs: {}, children: [] };
  const stack: Element[] = [root];
  const top = (): Element => stack[stack.length - 1] ?? root;
  const re = new RegExp(TOKEN.source, "g");
  let at = 0;
  for (let m = re.exec(html); m !== null; m = re.exec(html)) {
    if (m.index > at) top().children.push(decodeEntities(html.slice(at, m.index)));
    at = re.lastIndex;
    const [, close, open, attrs, slash] = m;
    if (close !== undefined) {
      const name = close.toLowerCase();
      for (let i = stack.length - 1; i > 0; i--)
        if (stack[i]?.name === name) {
          stack.length = i;
          break;
        }
      continue;
    }
    // A comment or the doctype.
    if (open === undefined) continue;
    const node: Element = { name: open.toLowerCase(), attrs: attrsOf(attrs ?? ""), children: [] };
    top().children.push(node);
    if (RAW.has(node.name)) {
      const end = html.toLowerCase().indexOf(`</${node.name}`, at);
      const stop = end < 0 ? html.length : end;
      node.children.push(html.slice(at, stop));
      const gt = html.indexOf(">", stop);
      at = gt < 0 ? html.length : gt + 1;
      re.lastIndex = at;
      continue;
    }
    if (slash !== "/" && !VOID.has(node.name)) stack.push(node);
  }
  if (at < html.length) top().children.push(decodeEntities(html.slice(at)));
  return root;
}

/** Each element of a tree with this name, in document order. */
function find(node: Element, name: string): Element[] {
  const out: Element[] = [];
  for (const c of node.children)
    if (typeof c !== "string") {
      if (c.name === name) out.push(c);
      out.push(...find(c, name));
    }
  return out;
}

function dropped(e: Element): boolean {
  return DROP.has(e.name) || e.attrs["aria-hidden"] === "true";
}

/** The text of an element and all it holds, without the dropped elements. */
function textOf(node: Node): string {
  if (typeof node === "string") return node;
  return dropped(node) ? "" : node.children.map(textOf).join("");
}

function oneLine(s: string): string {
  return s.replace(/\s+/g, " ").trim();
}

/**
 * True when two parts of a line meet at an element edge with no space. The
 * page then shows them apart (one is a block in CSS, such as a source under
 * its read date), so the twin puts one space between them. No space goes after
 * an open bracket or a slash, and none before a mark that ends a phrase.
 */
function spaceBetween(before: string, next: string): boolean {
  const a = before.at(-1) ?? "";
  const b = next[0] ?? "";
  if (a === "" || b === "" || /\s/.test(a) || /\s/.test(b)) return false;
  if (/[([/“‘]/.test(a)) return false;
  return !/[.,;:!?)\]/%’”-]/.test(b);
}

/** The rules of one page: each element of its main becomes markdown, or the build stops. */
class Twin {
  // A plain field: Node's type stripping does not take a constructor parameter property.
  private readonly path: string;

  constructor(path: string) {
    this.path = path;
  }

  private noRule(name: string, parent: string): never {
    throw new Error(
      `${this.path}: the twin has no rule for the element <${name}> inside <${parent}>`,
    );
  }

  /**
   * The absolute URL of a link, so the link works when an agent reads the twin
   * from another URL. A link with a scheme, such as https: or mailto:, stays as it is.
   */
  private absolute(href: string): string {
    if (href.startsWith("//")) return `https:${href}`;
    if (href.startsWith("/")) return `${SITE_ORIGIN}${href}`;
    if (href.startsWith("#")) return `${SITE_ORIGIN}${this.path}${href}`;
    if (/^[a-z][a-z0-9+.-]*:/i.test(href)) return href;
    return new URL(href, `${SITE_ORIGIN}${this.path}`).href;
  }

  /** The child elements of a list, a table, or a description list. Text between them must be space. */
  private parts(e: Element, allowed: readonly string[]): Element[] {
    const out: Element[] = [];
    for (const c of e.children) {
      if (typeof c === "string") {
        if (c.trim() !== "") this.noRule("text", e.name);
        continue;
      }
      if (dropped(c)) continue;
      if (!allowed.includes(c.name)) this.noRule(c.name, e.name);
      out.push(c);
    }
    return out;
  }

  /** The markdown blocks of a run of nodes. Text and inline elements join into one paragraph. */
  blocks(nodes: readonly Node[], parent: string): string[] {
    const out: string[] = [];
    let run: Node[] = [];
    const flush = () => {
      const text = this.inline(run, parent);
      if (text !== "") out.push(text);
      run = [];
    };
    for (const n of nodes) {
      if (typeof n === "string") run.push(n);
      else if (dropped(n)) continue;
      else if (INLINE.has(n.name)) run.push(n);
      else {
        flush();
        out.push(...this.block(n, parent));
      }
    }
    flush();
    return out;
  }

  private block(e: Element, parent: string): string[] {
    const level = HEADINGS[e.name];
    if (level !== undefined) {
      const text = this.inline(e.children, e.name);
      return text === "" ? [] : [`${"#".repeat(level)} ${text}`];
    }
    switch (e.name) {
      case "div":
      case "section":
        return this.blocks(e.children, e.name);
      // The title line of the twin holds the h1.
      case "h1":
        return [];
      case "p": {
        const text = this.inline(e.children, "p");
        return text === "" ? [] : [text];
      }
      case "ul":
      case "ol":
        return this.list(e);
      case "table":
        return this.table(e);
      case "dl":
        return this.definitions(e);
      case "pre":
        return [this.fence(e)];
      default:
        return this.noRule(e.name, parent);
    }
  }

  private list(e: Element): string[] {
    const lines = this.parts(e, ["li"]).map((li, i) => {
      const marker = e.name === "ol" ? `${i + 1}. ` : "- ";
      const body = this.blocks(li.children, "li").join("\n\n");
      return `${marker}${body.replace(/\n(?=.)/g, `\n${" ".repeat(marker.length)}`)}`;
    });
    return lines.length === 0 ? [] : [lines.join("\n")];
  }

  private table(e: Element): string[] {
    const head: string[][] = [];
    const body: string[][] = [];
    const cell = (c: Element) => this.inline(c.children, c.name).replace(/\|/g, "\\|");
    const row = (tr: Element) => this.parts(tr, ["th", "td"]).map(cell);
    for (const part of this.parts(e, ["thead", "tbody", "tfoot", "tr"])) {
      if (part.name === "tr") {
        body.push(row(part));
        continue;
      }
      const into = part.name === "thead" ? head : body;
      for (const tr of this.parts(part, ["tr"])) into.push(row(tr));
    }
    const rows = [...head, ...body];
    const header = rows.shift();
    if (header === undefined) return [];
    const width = Math.max(header.length, ...rows.map((r) => r.length));
    const line = (cells: readonly string[]) =>
      `| ${Array.from({ length: width }, (_, i) => cells[i] ?? "").join(" | ")} |`;
    return [[line(header), line(Array(width).fill("---")), ...rows.map(line)].join("\n")];
  }

  /** A description list: one item per term, its definitions after a colon. A div may wrap a pair. */
  private definitions(e: Element): string[] {
    const lines: string[] = [];
    let defined = 0;
    const pairs = this.parts(e, ["dt", "dd", "div"]).flatMap((x) =>
      x.name === "div" ? this.parts(x, ["dt", "dd"]) : [x],
    );
    for (const x of pairs) {
      const text = this.inline(x.children, x.name);
      if (x.name === "dt") {
        lines.push(`- **${text}**`);
        defined = 0;
      } else {
        if (lines.length === 0) this.noRule("dd", "dl");
        lines[lines.length - 1] += `${defined === 0 ? ":" : ";"} ${text}`;
        defined += 1;
      }
    }
    return lines.length === 0 ? [] : [lines.join("\n")];
  }

  private fence(e: Element): string {
    const text = textOf(e).replace(/^\n/, "").replace(/\s+$/, "");
    const longest = Math.max(0, ...[...text.matchAll(/`+/g)].map((m) => m[0].length));
    const marks = "`".repeat(Math.max(3, longest + 1));
    return `${marks}\n${text}\n${marks}`;
  }

  /** One line of markdown from a run of text and inline elements. */
  inline(nodes: readonly Node[], parent: string): string {
    let out = "";
    let edge = false;
    for (const n of nodes) {
      if (typeof n !== "string" && dropped(n)) continue;
      const text = typeof n === "string" ? n : this.inlineOf(n, parent);
      const isEdge = typeof n !== "string";
      if ((edge || isEdge) && spaceBetween(out, text)) out += " ";
      out += text;
      edge = isEdge;
    }
    return oneLine(out);
  }

  private inlineOf(e: Element, parent: string): string {
    switch (e.name) {
      case "a": {
        const text = this.inline(e.children, "a");
        const href = e.attrs.href;
        return text === "" || !href ? text : `[${text}](${this.absolute(href)})`;
      }
      case "code": {
        const text = oneLine(textOf(e));
        if (text === "") return "";
        const longest = Math.max(0, ...[...text.matchAll(/`+/g)].map((m) => m[0].length));
        const marks = "`".repeat(longest + 1);
        const pad = text.startsWith("`") || text.endsWith("`") ? " " : "";
        return `${marks}${pad}${text}${pad}${marks}`;
      }
      case "strong": {
        const text = this.inline(e.children, "strong");
        return text === "" ? "" : `**${text}**`;
      }
      case "em": {
        const text = this.inline(e.children, "em");
        return text === "" ? "" : `*${text}*`;
      }
      case "span":
      case "small":
        return this.inline(e.children, e.name);
      default:
        return this.noRule(e.name, parent);
    }
  }
}

/**
 * The twin of a built root page: `# <h1>`, the description, then the main as
 * markdown. The description line is left out when it equals the first
 * paragraph, or the h1 and the first paragraph. It keeps headings, paragraphs, links (a site path becomes
 * absolute), lists, tables, description lists, code, pre, strong, and em. It
 * drops svg, button, script, style, and each element with aria-hidden="true".
 * It throws on any other element, and on a page without one main, one h1, or a description.
 */
export function siteTwin(html: string, path: string): SiteTwin {
  const mains = find(parse(html), "main");
  const main = mains[0];
  if (mains.length !== 1 || main === undefined)
    throw new Error(`${path}: the page has ${mains.length} main elements`);
  const h1s = find(main, "h1");
  const h1 = h1s[0];
  if (h1s.length !== 1 || h1 === undefined)
    throw new Error(`${path}: the main has ${h1s.length} h1`);
  const description = descriptionsOf(html)[0];
  if (description === undefined) throw new Error(`${path}: the page has no description meta`);
  const title = oneLine(textOf(h1));
  const body = new Twin(path).blocks(main.children, "main");
  // The home description is its h1 and its lede. A description line would then
  // repeat the page, so the twin writes it only when it adds text.
  const first = plain(body[0] ?? "");
  const repeats = [first, `${title} ${first}`].includes(plain(description));
  return {
    path,
    title,
    description,
    markdown: `${[`# ${title}`, ...(repeats ? [] : [description]), ...body].join("\n\n")}\n`,
  };
}

/** The text of one markdown line without the link targets and the code marks, for a compare. */
function plain(line: string): string {
  return oneLine(line.replace(/\[([^\]]*)\]\([^)]*\)/g, "$1").replace(/`/g, ""));
}

/** The URL path of a root page from its file in dist: `index.html` is `/`, `a/index.html` is `/a/`. */
export function rootPathOf(file: string): string {
  return `/${file.replace(/(^|\/)index\.html$/, "$1")}`;
}
