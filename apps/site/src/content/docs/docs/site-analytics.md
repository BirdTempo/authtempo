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

Each HTML page of the site loads one Google Tag Manager container, `GTM-KW2ZCGC3`. The container runs one Google Analytics 4 tag for the stream `G-K7J07TSRRQ`. The tag sends three events of enhanced measurement: page view (`page_view`), outbound click (`click`), and file download (`file_download`). Each event holds the page address, the page title, and the referrer. It also holds the language, the screen size, the browser, and the device. Google also finds the place of the visitor from the IP address.

Google Analytics 4 also collects these events on its own, with no setting of the site:

- `first_visit`: the first time a visitor uses the site
- `session_start`: the start of a visit
- `user_engagement`: the page is in focus for at least one second

The list comes from the Google help page [Automatically collected events](https://support.google.com/analytics/answer/9234069). That page does not document how these events behave where analytics storage is denied.

The browser of each visitor connects to the servers of Google to load the container and to send the page data. In each region, Google sees the IP address and the user-agent of the browser, and the address of the page. This holds also where analytics storage is denied. Google states how it uses this data on the page [How Google uses information from sites or apps that use our services](https://policies.google.com/technologies/partner-sites).

The owner decided on 2026-12-13 that the settings of enhanced measurement below are off:

- Scrolls (`scroll`)
- Site search (`view_search_results`)
- Form interactions (`form_start`, `form_submit`)
- Video engagement (`video_start`, `video_progress`, `video_complete`)

The owner also decided that user-provided data collection is off. These are settings in the Google account, and the code of this site cannot set them. The script `probe-container` reads the published container. It fails when a setting of this list is on, or when an event that this page does not name is on. It also fails when the container collects user-provided data. It also fails when the container holds no Google tag, names another destination, lacks its own id, or cannot be read. Each deploy of this site runs this check and stops when it fails.

The owner sets in Google Analytics how long Google keeps the data. This page states no value, because Google holds that setting.

The CSP of each page names three hosts for the tag:

| Host | What the page may load from it |
| --- | --- |
| `https://www.googletagmanager.com` | The container script, images, and requests |
| `https://*.google-analytics.com` | Images and requests |
| `https://*.analytics.google.com` | Requests |

## Consent and cookies

The site has no consent banner. Each page sets the consent defaults of Google Analytics 4 before the tag runs. The choice depends on the place of the visitor. Google finds the place from the IP address. A VPN or a wrong address list can put a visitor in a place that is not the true one.

The site does not honour the Global Privacy Control signal. A visitor with the signal on gets the same choice as each other visitor of the same place.

- The ad signals `ad_storage`, `ad_user_data`, and `ad_personalization` are denied for each visitor.
- For a visitor from one of 44 places, `analytics_storage` is denied. The tag sets no analytics cookie. The tag still sends cookieless pings to Google. A ping holds the page address and the browser data, and Google sees the IP address.
- For each other visitor, `analytics_storage` is granted. The tag sets the cookies `_ga` and `_ga_K7J07TSRRQ` at once, with no banner and no question.

The rule of the list: the European Economic Area, the United Kingdom, Switzerland, and the places with a data protection law of the same model. A doubtful place goes on the list, so it gets no cookie.

The 44 places are these:

- The 27 states of the European Union.
- Seven places of the European Union with their own country code: French Guiana, Guadeloupe, Martinique, Mayotte, Réunion, Saint Martin, and Åland.
- Iceland, Liechtenstein, and Norway. With the European Union, these make the European Economic Area.
- Svalbard and Jan Mayen, where the data protection law of Norway applies.
- The United Kingdom, Switzerland, Gibraltar, Jersey, Guernsey, and the Isle of Man.

The file `apps/site/src/data/site-analytics.ts` holds the list and the choice. A site test holds this page to that file.

## What the server counts

A small Worker counts each read of an agent file. The agent files are `llms.txt` and the other `llms` files, the Markdown copy of each page, the prompt files, `robots.txt`, and `agent/index.json`. No script of a browser can see these reads.

The Worker counts a read only when it is a GET request with status 200 for a file of the build. It does not count a cached read, where the server answers "not modified". It does not count a partial read, a HEAD request, or a path that is not a file.

Each count sends the event name `agent_fetch`, the path, the kind of file, the client class, and the status. It also sends a `client_id`. The status is always 200. The `client_id` is one fixed value for each client class. It is not an id of a person.

The client class is one of 18 names. The list holds the AI crawlers that the site names, then `browser` and `other`. No user-agent text leaves the Worker.

The Worker reads the user-agent header only to choose the class. It sends none of the header. The count never holds an IP address, a full user-agent, a query, or an id of a person. The send comes from the Worker, so Google sees an address of Cloudflare and not the address of the client.

The Worker never waits for the send, so the count never delays a reader. The send has a limit of 2 seconds. With no `GA_API_SECRET` set, the Worker serves each file and counts nothing. If the count fails, the Worker still serves the file.

The site can go back to static files with no Worker. The owner removes four keys of [the config](https://github.com/BirdTempo/authtempo/blob/main/apps/site/wrangler.jsonc), and the count stops.

The remote MCP server is another Worker, and this count does not run there.

## The library sends no telemetry

The library sends no telemetry. The row Telemetry of [the compare page](/compare/#cmp-g6) states it, and so does the [list of rules of the MCP server](/docs/reference/mcp/#the-rules).

The site and the library differ: the site sends page data to Google Analytics 4, and the library sends no data to its makers. The number labelled "vendors in the path" on the home page counts hosts in the source of core. It does not count this site.

## How to opt out

The site does not honour the Global Privacy Control signal. These ways out exist:

- The [Google Analytics opt-out browser add-on](https://support.google.com/analytics/answer/181881) stops the page data of the tag. It works in desktop browsers. The browser may still load the container.
- A content blocker, or a browser that refuses scripts, stops the tag.

None of these stops the server count. That count holds the path, the kind of file, the client class, and the status. It holds no IP address, no full user-agent, no query, and no id of a person.

The site keeps your theme choice in the local storage of the browser. The docs pages keep the open groups of the sidebar in the session storage. The site sends none of it.

For a question about this page or the data, use the contact of the [security policy](/docs/reference/security-policy/).

## Who controls the tag

The content security policy (CSP) of each page refuses each inline script that has no listed hash, and it refuses `eval`. It lets scripts load only from the site and from `https://www.googletagmanager.com`. Read the header of any page as the proof:

```sh
curl -sI https://authtempo.com/ | grep -i content-security-policy
```

The CSP does not stop a change of the container. A person with access to the Tag Manager account can make such a change. A container change needs no change of the code of this site.

The CSP does not stop these three things:

- The container can load another container or tag file from `https://www.googletagmanager.com`.
- A sandboxed custom template can run inside the container script.
- A tag can send page data to another Google Analytics property.

The controls for this are in the Google account, not in the code of this site. They are one user with the Publish permission, 2-step verification, and no custom template. The code of this site cannot check the first two. At each deploy, the deploy guard reads the published container. It refuses a custom template, a Custom HTML tag, or a Custom JavaScript variable.

## Next

- [Compare](/compare/)
- [The rules of the MCP server](/docs/reference/mcp/#the-rules)
