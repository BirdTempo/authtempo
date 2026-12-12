---
title: Analytics on this site
description: What authtempo.com measures in the browser and on the server, what the count never holds, and how a visitor opts out.
type: reference
sources:
  - apps/site/src/data/site-analytics.ts
  - apps/site/public/_headers.template
  - apps/site/wrangler.jsonc
---

**For:** a visitor or an operator who wants to know what authtempo.com measures about a visit.

**What it does:** this page states what the site sends to Google Analytics 4 and what a small Worker counts. It also states what neither one holds. The library is a separate product.

## Before you start

- Read [Security](/security/) for what the product protects. This page covers the site only.

## What the site measures in a browser

Each HTML page of the site loads one Google Tag Manager container, `GTM-KW2ZCGC3`. The container runs one Google Analytics 4 tag for the stream `G-K7J07TSRRQ`. The tag sends page views and the built-in events of Google Analytics 4.

A request to Google carries the IP address of the visitor and the address of the page. This is also true when the tag sets no cookie.

The CSP of each page names three hosts for the tag:

| Host | What the page may load from it |
| --- | --- |
| `https://www.googletagmanager.com` | The container script, images, and requests |
| `https://*.google-analytics.com` | Images and requests |
| `https://*.analytics.google.com` | Requests |

## Consent and cookies

The site has no consent banner. Each page sets the consent defaults of Google Analytics 4 before the tag runs. The choice depends on the place of the visitor. Google finds the place from the IP address.

- The ad signals `ad_storage`, `ad_user_data`, and `ad_personalization` are denied for each visitor.
- For a visitor from one of 44 places, `analytics_storage` is denied. The tag then sets no analytics cookie.
- For each other visitor, `analytics_storage` is granted. The tag sets the cookies `_ga` and `_ga_K7J07TSRRQ`.

The 44 places are these:

- The 27 states of the European Union.
- Seven places of the European Union with their own country code: French Guiana, Guadeloupe, Martinique, Mayotte, Réunion, Saint Martin, and Åland.
- Iceland, Liechtenstein, and Norway. With the European Union, these make the European Economic Area.
- Svalbard and Jan Mayen, where the data protection law of Norway applies.
- The United Kingdom, Switzerland, Gibraltar, Jersey, Guernsey, and the Isle of Man.

The file `apps/site/src/data/site-analytics.ts` holds the list and the choice. A site test holds this page to that file.

## What the server counts

A small Worker counts each read of an agent file. The agent files are `llms.txt` and the other `llms` files, the Markdown copy of each page, the prompt files, `robots.txt`, and `agent/index.json`. No script of a browser can see these reads.

Each count holds four values: the path, the kind of file, the client class, and the status. The client class is one of 18 names. The list holds the AI crawlers that the site names, then `browser` and `other`.

The Worker reads the user-agent header only to choose the class. It sends none of the header. The count never holds an IP address, a full user-agent, a query, or an id of a person. The send comes from the Worker, so Google sees an address of Cloudflare and not the address of the client.

If the count fails, the Worker still serves the file. The remote MCP server is another Worker, and this count does not run there.

## The library sends no telemetry

The library sends no telemetry. The row Telemetry of [the compare page](/compare/#cmp-g6) states it, and so does the [list of rules of the MCP server](/docs/reference/mcp/#the-rules).

The site and the library differ: the site sends page data to Google Analytics 4, and the library sends no data to its makers. The number labelled "vendors in the path" on the home page counts hosts in the source of core. It does not count this site.

## How to opt out

The site does not honour the Global Privacy Control signal. These ways out exist:

- The [Google Analytics opt-out browser add-on](https://support.google.com/analytics/answer/181881) stops the page data of the tag.
- A content blocker, or a browser that refuses scripts, stops the tag.

None of these stops the server count. That count holds no person data.

## What limits the tag

The CSP of each page limits what a script can do. The script rule allows the scripts of the site, its hashed inline scripts, and `https://www.googletagmanager.com`. It allows no `eval` and no inline script without a hash. The rules for images and requests allow no host but the three above.

The CSP cannot read inside the container. A tag in the container can still send page data to the three hosts. Read the header of any page as the proof:

```sh
curl -sI https://authtempo.com/ | grep -i content-security-policy
```

## Next

- [Compare](/compare/)
- [The rules of the MCP server](/docs/reference/mcp/#the-rules)
