---
title: "Micro-Automation in the Browser and Mailbox — Form-Fill Profiles, Email Templates, Smart Keywords, Right-Click Lookups and Form-Content Caching"
tags:
  - training
  - blue-team
  - soc
  - automation
  - micro-automation
  - soc-operations
---

# Micro-Automation in the Browser and Mailbox — Form-Fill Profiles, Email Templates, Smart Keywords, Right-Click Lookups and Form-Content Caching { #forms-keywords }

!!! abstract "What this page covers"
    The automation section dealt with the big processes a SOAR platform or a script can run end to end. This page starts a new section on the **small** things: the forms you fill, the phrases you type and the lookups you run dozens of times a day, which no SOAR playbook will ever touch. It covers what **micro-automation** is and how to find where it pays, with a keystroke-and-minutes inventory; **browser form filling** with saved profiles per incident type (and why an extension must be set to **manual fill**); **email templates** — Outlook Quick Parts in classic Outlook and the My Templates add-in in the new Outlook — with a re-image notification template; **smart keywords** in Firefox (bookmark keywords and custom search engines) and Chrome (site search shortcuts) that turn any REST-style URL into a one-word lookup, including URL encoding and the leak that happens when you mistype one; **right-click lookups** from a context-menu extension, with a minimal home-made extension explained line by line; and **form-content caching** that rescues a long case note from a misclick — with the trust and data-handling questions every browser extension raises. The 2026 view covers Manifest V3 and abandoned extensions, extension supply-chain compromises, built-in search-engine editing in Firefox, the new Outlook, and AI assistants inside case tools.

!!! note "Labels"
    **[Supplement]** = practical material you need to know, **[Correction]** = a commonly repeated claim that is wrong or outdated, **[Changed]**/**[Caution]** = what has changed recently and what is risky to do the old way. The organisation (Saltbush Freight), hostnames, usernames, ticket numbers, internal URLs, IPs and all timings are invented for illustration (`.example`, documentation and private IPs). Public tools and services are named only to describe what they do; mentioning them is not an endorsement.

## The 8 key points { #key-points }

1. **Micro-automation** removes the small, repetitive interactions that a SOAR platform doesn't cover: retyping the same ticket text, the same email, the same URL with one value changed. Each saves seconds; across a team and a year it saves weeks — and a lot of irritation.
2. Find targets by **counting**: what do you type, click or paste more than ten times a day? Multiply seconds by frequency by people before deciding what to build.
3. **Form fillers** save a profile of field values per incident type and fill a ticket form in one click, leaving only the specific details (user, host, times) to type. Set the extension to **manual fill**, or it fills every form automatically as the page loads.
4. **Email templates** (Quick Parts in classic Outlook, the My Templates add-in in the new Outlook) turn standard notifications — re-image notices, phishing replies, password resets — into one click plus a few placeholders.
5. **Smart keywords** turn any lookup whose URL has the value in it into a two-word command in the address bar (`tix 48213`, `ip 203.0.113.88`). Firefox does it with bookmark keywords or custom search engines, Chrome with **site search shortcuts**; both replace `%s` with what you type.
6. A **mistyped keyword** sends the whole text to your default search engine. Keep a clear naming scheme, and separate internal lookups from external ones so internal hostnames don't leak.
7. **Right-click (context-menu) lookups** let you highlight a value on any page and send it to a chosen service. A tiny home-made extension with only the `contextMenus` permission is often safer than a third-party one.
8. **Form-content caching** saves what you type in web forms so a misclick doesn't destroy twenty minutes of notes — but any extension that reads forms reads **sensitive data**. Vet the author, limit where it runs, and prefer your organisation's approved list.

## Why this matters in a SOC { #why }

A SOC analyst spends a surprising part of the day on **mechanical** work that needs no judgement: retyping the same description into a ticket, writing the fifth identical email of the day, copying an IP into a URL, re-entering notes that a browser threw away. None of it is big enough for a SOAR project — no one writes a playbook for "fill in the description box" — so it never gets fixed. Yet it is exactly the kind of toil that drains attention, invites copy-paste mistakes and makes the job feel like data entry.

Micro-automation is also the **easiest** automation to start with. It needs no budget, no integration project and often no coding; one analyst can set it up in an afternoon and share it with the team. And because it removes friction from the tools you already use, it makes every other part of the job — triage, investigation, documentation — slightly faster and less tiring.

## What micro-automation is { #micro-automation }

An analogy: SOAR is like a factory conveyor belt that moves boxes between machines. Micro-automation is the set of good hand tools at each workbench — a stamp instead of handwriting the address, a jig that holds the part in the right place. The conveyor belt doesn't make the hand tools unnecessary; the work at each bench still happens.

The usual families of micro-automation are:

| Family | What it removes | Examples on this page and the next |
| --- | --- | --- |
| Form filling | Re-entering the same field values | Form-fill profiles per incident type |
| Text expansion and templates | Retyping phrases, paragraphs and whole emails | Outlook Quick Parts / My Templates, text expanders |
| Smart keywords | Opening a site, finding the search box, pasting | `ip 203.0.113.88` in the address bar |
| Context-menu extensions | Copy → new tab → paste | Highlight → right-click → lookup |
| Form caching | Re-typing work lost to a misclick or crash | Form history extensions |
| Page modification | Clicking through awkward interfaces | User scripts (next page) |
| OS-level macros | Repetitive desktop actions across programs | AutoIt (next page) |

### Worked example — a micro-automation inventory { #inventory }

Before building anything, Saltbush's analysts keep a tally for two days of what they type and click repeatedly. Then they estimate seconds saved per use and multiply by daily uses across a 6-person team.

| Repeated action | Uses per analyst per day | Seconds now | Seconds with micro-automation | Team minutes saved per day |
| --- | --- | --- | --- | --- |
| Open ticket in the case tool by number (navigate, search, click) | 40 | 20 | 3 (`tix 48213`) | (20 − 3) × 40 × 6 / 60 = **68** |
| Reputation lookup of an IP or hash | 30 | 25 | 4 (keyword or right-click) | (25 − 4) × 30 × 6 / 60 = **63** |
| Fill a "false positive — IDS" closure form | 15 | 90 | 15 (profile + 2 fields) | (90 − 15) × 15 × 6 / 60 = **113** |
| Write the "machine will be re-imaged" email | 2 | 240 | 40 (template + placeholders) | (240 − 40) × 2 × 6 / 60 = **40** |
| Re-type notes lost to a misclick | 0.2 | 900 | 30 (restore from cache) | (900 − 30) × 0.2 × 6 / 60 = **17** |
| **Total** | | | | **≈ 300 minutes ≈ 5 hours a day** |

How to read it:

- Each row is **seconds** — nothing anyone would call a project. Together they are about **5 team-hours a day**, roughly 1,100 hours over a working year: more than half an analyst.
- The biggest win (the closure form) is not the one that feels most annoying (the lost notes). Counting beats intuition — the same lesson as the [toil inventory](../soc-life/automation-metrics-issues.md#toil-inventory).
- The lost-notes row is small in minutes but large in frustration: losing fifteen minutes of careful writing is the kind of event that ruins a shift. Some micro-automation is worth it for morale alone.

## Form filling in the browser { #form-filling }

### Why it helps { #form-filling-why }

Most SOC ticket and case tools are web forms. Every alert of a common type ends with the same description text, the same checkboxes, the same drop-down choices and the same closure code. Typing that by hand is slow, and — worse — inconsistent: one analyst writes "FP - benign scanner", another "false pos (scanner)", and the metrics that depend on those fields become noise.

A **form filler** (built into some browsers for addresses, and available as extensions for arbitrary fields) saves the values of every field on a page as a named **profile**. Next time you open the same kind of form, you pick the profile and every saved value snaps into place. You then type only what's specific to this case.

### Worked example — profiles for three incident types { #form-profiles }

Saltbush's case tool has a closure form with these fields: `Category`, `Severity`, `Closure code`, `Description`, `Actions taken`, `Notify user` (checkbox), `Affected host`, `Affected user`. The team creates three profiles with a form-filler extension:

| Field | Profile "FP – IDS scanner" | Profile "Malware – re-image" | Profile "Phish – reported, benign" |
| --- | --- | --- | --- |
| Category | Network intrusion attempt | Malware | Phishing |
| Severity | Low | High | Informational |
| Closure code | `false_positive` | `true_positive_remediated` | `benign_true_positive` |
| Description | Alert matched authorised vulnerability scanning from the approved scanner range; no further activity. | Malware detected and confirmed on host; host isolated and scheduled for re-image. | User-reported email reviewed; legitimate sender and content; no malicious links or attachments. |
| Actions taken | Verified source against scanner inventory. | Isolated host; collected volatile data; opened re-image ticket; reset user password. | Checked headers, links and attachments; replied to user. |
| Notify user | ☐ | ☑ | ☑ |
| Affected host | `<HOST>` | `<HOST>` | `<n/a>` |
| Affected user | `<USER>` | `<USER>` | `<USER>` |

Walking through one use: an IDS alert from the authorised scanner `10.40.0.5` arrives. The analyst confirms it's the scanner (the judgement step), opens the closure form, selects **FP – IDS scanner** from the extension's menu, and the first six fields fill in. The analyst replaces `<HOST>` and `<USER>` with the real values and saves. Ninety seconds becomes fifteen — and every scanner false positive is recorded **identically**, so the rule-health report can count them reliably.

Three design choices make this safe:

- **Placeholders, not blanks.** `<HOST>` and `<USER>` are deliberately ugly. A blank field can be missed; a field that still says `<HOST>` stands out on review, and if your case tool supports validation, a rule that rejects `<` in those fields catches it automatically.
- **Profiles fill fields, analysts make decisions.** The profile is chosen **after** the analyst has decided what the alert is. It must never replace the triage.
- **Closure codes drive automation.** In a mature SOC, the closure code triggers follow-ups (re-image tickets, indicator confidence changes — see [case management](../automation/use-cases-tools.md#case-management)). Picking the wrong profile therefore has consequences beyond one ticket, which is another reason the profile names must be clear and few.

### Manual fill mode { #manual-fill }

Many form-filler extensions, by default, fill matching forms **automatically when a page loads**, using a default profile. In a SOC that is dangerous: you open a case to read it, and the extension has silently changed its severity and description. If you then click Save for another reason, you've overwritten the record. Always switch such an extension to **manual fill mode** (fill only when you choose a profile), and test it on a non-production form first.

### Text expanders: the same idea everywhere { #text-expanders }

[Supplement] A **text expander** does for phrases what a form filler does for fields, but in any program: you type a short trigger and it is replaced with a longer text. For example, with a trigger scheme that starts with a semicolon:

```text
;fpscan  ->  Alert matched authorised vulnerability scanning from the approved scanner range; no further activity.
;isolate ->  Host isolated from the network via EDR at {{time}} pending investigation.
;ts      ->  2026-11-23T09:14:00Z   (current UTC time, inserted automatically)
```

- The semicolon prefix makes triggers that will never appear in normal writing, so nothing expands by accident.
- `{{time}}` and the `;ts` trigger show the most useful feature: **dynamic** values such as the current UTC timestamp, which analysts otherwise copy from a clock and often get wrong (local time instead of UTC).

Open-source expanders such as Espanso work across Windows, macOS and Linux; AutoHotkey "hotstrings" do the same on Windows. Check your organisation's software policy before installing one: a text expander sees every keystroke.

## Email templates: Outlook Quick Parts and My Templates { #email-templates }

SOC analysts send the same few emails again and again: "your machine will be re-imaged", "the email you reported is safe", "we've reset your password because…". Writing them from scratch is slow and produces inconsistent, sometimes confusing messages to users.

**Classic Outlook for Windows** has a feature called **Quick Parts** for reusable blocks of text:

1. In a new email, write the text you want to reuse and select it.
2. On the **Insert** tab, choose **Quick Parts → Save Selection to Quick Part Gallery**.
3. Give it a clear name — for example `re-image`.
4. Next time, open a new email, click **Quick Parts**, and pick `re-image` from the gallery. The block drops into the email.

A re-image notification template might look like this:

```text
Subject: Action required: your computer <HOST> will be rebuilt

Hello <FIRST NAME>,

Our security team found malicious software on your computer (<HOST>) on <DATE>.
To make sure it is fully removed, IT will rebuild the computer on <REBUILD DATE>.

What you need to do:
  1. Save any files stored only on this computer to your OneDrive or team share by <DEADLINE>.
  2. Do not use this computer until IT contacts you. A loan laptop is available from the service desk.
  3. We have reset your password as a precaution. You will receive a separate message to set a new one.

Reference: <CASE NUMBER>. Questions: reply to this email or call the service desk on <PHONE>.

Saltbush Freight Security Operations
```

- Every value that changes is an obvious `<PLACEHOLDER>`, for the same reason as in the form profiles: unfilled placeholders are easy to spot before you send.
- It tells the user **what happened, what will happen, and what to do**, in numbered steps. Consistent, plain messages cut follow-up calls and make it harder for a phisher to imitate a vague "security" email.
- It contains no technical detail of the malware: that belongs in the case, not in an email that might be forwarded.

**The new Outlook for Windows and Outlook on the web do not have Quick Parts.** Their equivalent is the **My Templates** add-in: you save short text-only snippets and insert them from the compose window. It's limited (text only, and each template has a size limit of about 32 KB), so long, formatted templates may need to be kept as draft messages or as shared templates in your ticketing system instead.

## Smart keywords: one-word lookups from the address bar { #smart-keywords }

### Why they work { #smart-keywords-why }

Look at the URL the next time you search for something on a security tool or your case system. Very often it follows a fixed pattern where only the searched value changes:

```text
https://tickets.saltbush.example/case/48213
https://tickets.saltbush.example/case/48214
https://www.virustotal.com/gui/search/203.0.113.88
https://www.virustotal.com/gui/search/198.51.100.7
```

Because the rest of the URL is constant, the browser can build it for you. A **smart keyword** is a saved URL with `%s` where the value goes, plus a short keyword. You type the keyword, a space and the value in the address bar; the browser substitutes the value for `%s` and goes straight to the result page — no loading the home page, finding the search box, pasting and clicking.

### Firefox: bookmark keywords and custom search engines { #firefox-keywords }

Firefox offers two ways to do this.

**Bookmark keywords** (the long-standing way):

1. Open a result page, for example `https://tickets.saltbush.example/case/48213`, and bookmark it.
2. Edit the bookmark: rename it to something generic ("Case by number"), replace the specific value in the URL with `%s` — `https://tickets.saltbush.example/case/%s` — and enter a **keyword**, `tix`.
3. Save. Now type `tix 48213` in the address bar and press Enter.

**Custom search engines** (current Firefox versions): in **Settings → Search**, under the additional search engines section, choose **Add search engine**, give it a name, paste the URL with `%s` in place of the search term, and set a keyword. The effect is the same; search engines are easier to manage as a list.

A useful Firefox detail: `%s` is **URL-encoded** (special characters like `=`, `&`, `/` and spaces are converted to `%3D`, `%26`, `%2F`, `%20`), which is almost always what you want. `%S` (capital S) inserts the text **unencoded**, for the rare site that needs the raw value.

### Chrome and Edge: site search shortcuts { #chrome-keywords }

Chrome doesn't do this with bookmarks. Instead:

1. Open **Settings → Search engine → Manage search engines and site search** (or right-click the address bar and choose the option to manage search engines).
2. Under **Site search**, click **Add**.
3. Fill in a **Name** ("Case by number"), a **Shortcut** (`tix`) and the **URL with `%s` in place of the query** (`https://tickets.saltbush.example/case/%s`).
4. Save. In the address bar, type `tix`, then a space or Tab, then `48213`, and press Enter.

Microsoft Edge has the same feature under its own address-bar and search settings.

### Worked example — a SOC keyword set { #keyword-set }

Saltbush shares this set with every new analyst (as an exported list, or a short setup guide):

| Keyword | URL template | Typing this… | …opens |
| --- | --- | --- | --- |
| `tix` | `https://tickets.saltbush.example/case/%s` | `tix 48213` | `https://tickets.saltbush.example/case/48213` |
| `asset` | `https://cmdb.saltbush.example/search?host=%s` | `asset wks-fin-07` | `https://cmdb.saltbush.example/search?host=wks-fin-07` |
| `who` | `https://directory.saltbush.example/people?q=%s` | `who j.moreau` | `https://directory.saltbush.example/people?q=j.moreau` |
| `siem` | `https://siem.saltbush.example/search?q=%s&range=24h` | `siem host=wks-fin-07` | `https://siem.saltbush.example/search?q=host%3Dwks-fin-07&range=24h` |
| `xvt` | `https://www.virustotal.com/gui/search/%s` | `xvt 203.0.113.88` | `https://www.virustotal.com/gui/search/203.0.113.88` |

Reading the table:

- `tix`, `asset` and `who` go to **internal** systems: the value never leaves the network. These are safe for any value, including internal hostnames and usernames.
- `siem host=wks-fin-07` shows URL encoding at work: the `=` you typed becomes `%3D`, so the SIEM receives the whole string `host=wks-fin-07` as one query instead of the browser treating `=` as part of the URL structure. The `&range=24h` stays as written because it's part of the template, not the typed value.
- `xvt` goes to an **external** service. The `x` prefix is a team convention: every keyword that sends data outside the organisation starts with `x`, so an analyst thinks before typing an internal value after it.

### The mistyped-keyword leak { #keyword-leak }

What happens if you type `tixx 48213` or `assett wks-fin-07`? The browser doesn't recognise the keyword, so it treats the whole text as a **search** and sends it to your default search engine. One typo, and an internal hostname, a username or a case number is now in a public search engine's logs; with an IOC, it might even be visible to an attacker watching for searches of their infrastructure.

How to reduce the risk:

- Keep keywords **short, distinct and consistent** (`tix`, `asset`, `who`) rather than clever.
- Use a **prefix for external services** (`x...`) so internal values are never typed after them by habit.
- Consider setting the analysts' default search engine (through browser policy) to one your organisation has approved, and turn off address-bar search suggestions, which send keystrokes to the search provider **as you type**, before you even press Enter.
- For anything sensitive, use an internal keyword or the tool's own search box.

This is the same OPSEC principle covered in [researching safely](../analysis-opsec/passive-osint-failures.md): every lookup is also a disclosure to whoever runs the service.

## Right-click lookups: context-menu extensions { #context-menu }

Smart keywords still need you to copy the value. A **context-menu extension** goes one step further: highlight an IP, domain or hash on any page — an alert, an email header, a log viewer — right-click, and choose a lookup service from the menu. The extension builds the URL from your selection and opens it in a new tab.

Several third-party extensions have offered exactly this (one popular example was called "Threat Analytics Search"), letting you define REST-style URL patterns and listing them in the right-click menu. Many of those single-developer extensions have since been abandoned or removed from stores, so if you use one, check that it's maintained and what permissions it asks for.

### Worked example — a minimal home-made lookup menu { #own-extension }

[Supplement] Because a right-click lookup is so simple, a small in-house extension is often the safest option: you know exactly what it does and it needs almost no permissions. This is a complete Chrome/Edge extension in two files.

`manifest.json`:

```json
{
  "manifest_version": 3,
  "name": "Saltbush SOC Lookups",
  "version": "1.0",
  "permissions": ["contextMenus"],
  "background": { "service_worker": "background.js" }
}
```

- `"manifest_version": 3` — the current extension format; Chrome no longer runs the older version 2.
- `"permissions": ["contextMenus"]` — the **only** permission. The extension can add items to the right-click menu and receives the selected text when you click one. It cannot read pages, see your browsing, or access any site's data.
- `"background": { "service_worker": "background.js" }` — the script that creates the menu and handles clicks.

`background.js`:

```javascript
const lookups = {
  "case":  "https://tickets.saltbush.example/case/",
  "asset": "https://cmdb.saltbush.example/search?host=",
  "siem":  "https://siem.saltbush.example/search?range=24h&q=",
  "xvt":   "https://www.virustotal.com/gui/search/"
};

chrome.runtime.onInstalled.addListener(() => {
  for (const [id, base] of Object.entries(lookups)) {
    chrome.contextMenus.create({ id: id, title: id + ": %s", contexts: ["selection"] });
  }
});

chrome.contextMenus.onClicked.addListener((info) => {
  const base = lookups[info.menuItemId];
  const value = info.selectionText.trim();
  chrome.tabs.create({ url: base + encodeURIComponent(value) });
});
```

Line by line:

- `const lookups = {...}` — one entry per service: a short ID and the URL **up to** the point where the value goes. Adding a service is one line.
- `chrome.runtime.onInstalled.addListener(...)` — runs once when the extension is installed or updated, which is when menu items should be created.
- `for (const [id, base] of Object.entries(lookups))` — loop over every service.
- `chrome.contextMenus.create({ id: id, title: id + ": %s", contexts: ["selection"] })` — add a menu item. In the title, `%s` is replaced by the selected text, so the menu shows, for example, `xvt: 203.0.113.88` — you see exactly what will be sent before you click. `contexts: ["selection"]` means the items appear only when text is highlighted.
- `chrome.contextMenus.onClicked.addListener((info) => {...})` — runs when you click one of the items. `info` tells us which item (`menuItemId`) and what was selected (`selectionText`).
- `info.selectionText.trim()` — removes stray spaces that often come with a highlighted value.
- `encodeURIComponent(value)` — URL-encodes the value, so a selection like `host=wks-fin-07` or a URL with `&` in it doesn't break the address.
- `chrome.tabs.create({ url: ... })` — opens the result in a new tab. Creating a tab needs no extra permission.

What you see: highlight `203.0.113.88` in an alert, right-click, and the menu shows four items — `case: 203.0.113.88`, `asset: 203.0.113.88`, `siem: 203.0.113.88`, `xvt: 203.0.113.88`. Click `siem:` and a new tab opens on `https://siem.saltbush.example/search?range=24h&q=203.0.113.88`. Load it through the browser's extension page in developer mode for testing, then distribute it through your organisation's managed extension policy rather than asking analysts to side-load it.

## Caching form contents { #form-caching }

Everyone has done it: twenty minutes into writing detailed case notes, you press Backspace outside the text box, click the wrong link, or the session times out — and the form is gone. Many case and ticket tools don't save a text box until you press **Save**, and the browser forgets unsaved form content when you leave the page.

**Form-caching extensions** (Form History Control and Textarea Cache are two long-standing examples) save what you type into web forms as you type it, so you can bring it back after an accident. When it saves an investigation write-up, it feels like magic.

But consider what such an extension does: it **reads and stores everything you type into web pages**. In a SOC that includes case notes about incidents, usernames, internal hostnames, sometimes passwords typed into the wrong box. So:

- **Vet the author and the extension.** Who publishes it, how long has it existed, is it still maintained, what permissions does it ask for? An extension that reads all forms on all sites needs broad access by design.
- **Limit where it runs.** If the extension lets you restrict it to specific sites (only your case tool), do so. Exclude password fields and identity-provider pages.
- **Know where the data goes.** It should stay on your machine, in the browser profile — not be synced to someone's server. And remember that anything stored in the browser profile is exactly what **infostealer malware** collects (Credentials from Web Browsers, T1555.003; Steal Web Session Cookie, T1539).
- **Prefer built-in options.** If your case tool can auto-save drafts, turn that on and you may not need an extension at all. Writing long notes in a local text editor and pasting them in is a low-tech alternative.
- **Follow your organisation's extension policy.** Many organisations allow only approved extensions through browser management. That is a good thing, not an obstacle — see the caution below.

## The 2026 view { #trends }

!!! success "[2026 Current] Still valid"
    Everything on this page still works and still pays: form-fill profiles, email templates, text expanders, smart keywords and right-click lookups are among the cheapest productivity gains in a SOC. Counting repeated actions before building, using obvious placeholders, keeping internal and external lookups apart and vetting every extension are all current good practice.

!!! info "[Changed] What has changed"
    - **Chrome finished removing Manifest V2 extensions.** Chrome began disabling version-2 extensions in 2024, and by Chrome 138 (July 2025) they were disabled on all channels, with the enterprise exception removed in Chrome 139. Older single-developer tools that were never updated — including some form fillers and lookup menus — simply stopped working. Check that anything you rely on is a version-3 extension, or write your own as above.
    - **Firefox can now add custom search engines directly in Settings → Search** (from Firefox 140), with a name, a `%s` URL and a keyword — easier to manage than bookmark keywords, which still work.
    - **Chrome's site search shortcuts** live under **Manage search engines and site search**; the old "Edit search engines" right-click wording has changed, but `%s` URLs and keywords work as before.
    - **The new Outlook has no Quick Parts.** Its replacement is the **My Templates** add-in (short, text-only snippets, roughly 32 KB each); classic Outlook still has Quick Parts. Plan where your team's templates live — a shared mailbox's templates, the ticketing system or a shared document — rather than in one analyst's profile.
    - **Case tools now include AI assistants** that draft case summaries, closure notes and user emails. They reduce typing, but treat their drafts like a form-fill profile: a starting point that the analyst checks, especially facts, times and names.

!!! warning "[Caution] What is wrong or risky to do the old way"
    - **Don't install browser extensions casually on an analyst workstation.** In December 2024 attackers phished the developer accounts of several Chrome extensions, including a security vendor's, and pushed malicious updates that stole session cookies and other data from users. Extensions update silently; a trusted one can turn hostile overnight. Use your organisation's allowlist (managed browser policy) and keep the number of extensions small. Malicious extensions are a known persistence and collection technique (Software Extensions: Browser Extensions, T1176.001).
    - **Don't leave form fillers in automatic mode.** Silent filling on page load can overwrite case records.
    - **Don't send internal values to external lookup keywords**, and remember that a mistyped keyword — or address-bar suggestions — sends text to your search engine.
    - **Don't put sensitive details in email templates or snippets that sync to personal or cloud accounts** without checking where they're stored.
    - **Don't rely on form caching as your record.** The case system is the record; save often.

## Practice questions { #quiz }

### Question 1

A colleague says micro-automation isn't worth the effort because "it only saves a few seconds here and there." Using the inventory on this page, explain why that reasoning is wrong, and how you would decide which micro-automation to build first.

??? success "Answer and explanation"
    The seconds multiply. A 75-second saving on a form filled 15 times a day by 6 analysts is about 113 minutes a day; across the five rows in the inventory, the team saves about 5 hours a day — roughly 1,100 hours a year, more than half an analyst's working time — for setup measured in hours. On top of that, consistency improves (identical closure text and codes make metrics reliable), mistakes drop, and some items (like restoring lost notes) matter more for morale than their minutes suggest. To decide what to build first: **count** for a few days what you type, click and paste repeatedly; estimate seconds saved × uses per day × number of people; and start with the highest totals that are also low-risk (internal lookups and templates before anything that touches sensitive data or external services).

### Question 2

An analyst sets up a smart keyword `vt` for an external reputation site and a keyword `host` for the internal asset database. One day they type `vt wks-fin-07` by mistake, and another day `hots wks-fin-07`. What happened in each case, and what would you change in the team's keyword setup?

??? success "Answer and explanation"
    In the first case the internal hostname was sent to an **external** service, which now has a record of it (and possibly shares searches with others). In the second, the keyword `hots` didn't exist, so the browser treated the whole text as a search and sent `hots wks-fin-07` to the **default search engine** — another external disclosure; with address-bar suggestions on, even partial typing is sent as you type. Changes: give every external keyword a clear prefix such as `x` (`xvt`) so internal values aren't typed after it by habit; keep internal keywords short and consistent; set the default search engine through browser policy to an approved one and turn off search suggestions on analyst machines; and for sensitive values use internal keywords or the tool's own search box.

### Question 3

Your team wants a form-caching extension because an analyst lost forty minutes of notes last week. What questions would you ask before approving it, and what alternatives would you consider?

??? success "Answer and explanation"
    Questions: Who publishes it and how long has it existed? Is it still maintained, and is it a current (Manifest V3) extension? What permissions does it need, and can it be **limited to the case tool's site** and exclude password and sign-in pages? Where does it store data — only locally, or synced to a server? How long does it keep data, and can it be cleared? Can it be deployed and pinned to a reviewed version through the organisation's managed browser policy? Remember that it will read everything typed into the sites it covers, and that browser-profile data is what infostealers target (T1555.003, T1539); a compromised extension update would be a serious incident (T1176.001). Alternatives: turn on **auto-save drafts** in the case tool if it has them (or ask the vendor); write long notes in a local editor and paste them in; save partial notes frequently; and fix the root cause if the lost work came from session time-outs that are shorter than a realistic writing session.

## Related { #related }

- [The Paradox of Automation and the Future of SOC Automation](../automation/paradox-future.md) — the previous section's close: toil, SLOs and protected engineering time
- [SOAR Use Cases and Tools](../automation/use-cases-tools.md) — closure codes, case management and DIY scripts
- [Automation Preconditions, Efficiency and Metrics](../soc-life/automation-metrics-issues.md) — the toil inventory and operational efficiency
- [Researching Safely — Passive Sources and Common OPSEC Failures](../analysis-opsec/passive-osint-failures.md) — what every lookup discloses
- [Quality & Case Review](../quality-review/index.md) — what good case notes contain
