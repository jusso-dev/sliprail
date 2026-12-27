# Design: Sliprail

The design system for the Sliprail console, its reports, and its documentation. Read this before you change a page. If a page needs something that is not here, change this file first.

The values are in [web/src/tokens.css](web/src/tokens.css). Do not write colours, fonts, or corner sizes anywhere else.

## Who it is for

People who look after servers and the people who audit them. They open Sliprail for a task and want to finish it. They must be able to trust what it says, so the pages are calm, exact, and plain.

- **Genre:** modern-minimal
- **Structure:** every page of the console is a workbench: a title, its actions, then the work. The main list comes first, and the rest is in tabs. The sign-in page is the only place for the brand.

## Logo

A slip rail is a gate made of loose rails. One is drawn aside to let someone through, and then put back. The mark is three rails that also make an S, with the middle one drawn aside.

- Use `LogoMark` and `Logo` in [web/src/components/Logo.tsx](web/src/components/Logo.tsx), or the files in [docs/images](docs/images).
- The gate is ink, or white on dark. The rail is always the accent.
- Leave space around it, at least as wide as one rail is high. Do not put it in a box, tilt it, or animate it.

## Colour

| Use | Token |
| --- | --- |
| Page | `slate-50` |
| Panels, fields, sidebar | `white`, with a `slate-200` line around them |
| Text | `slate-900`; less important `slate-600`; least `slate-500` |
| The accent: the main action, the current page, focus | `teal-800`, on tint `teal-50` |
| Fine | `emerald-600` |
| Needs a look | `amber-500` |
| Needs action, or ends something | `rose-700` |

- One accent. Green, amber, and red only ever mean a state, and a word always says the same thing.
- Text has a contrast of at least 4.5 to 1.
- Only terminals and recordings are dark.

## Type

IBM Plex Sans for everything, and IBM Plex Mono for what people copy: host names, hashes, commands. Sliprail serves both, so no page loads anything from elsewhere.

- Page title 22 px, section heading 15 px, body 14 px, tables and labels 13 px, notes 12 px. Nothing is smaller.
- Two weights beside regular: 500 for names and headings, 600 for page titles.
- Sentence case everywhere. No capitals for emphasis, and no italic headings.

## Components

Use these. Do not build a second version of one inside a page.

- **Page header:** `PageHeader`. Only the title and the actions. The main action is last, at the right.
- **Tabs:** `Tabs` for the parts of a page. `Segments` for a short filter of two or three choices.
- **Search and filters:** `SearchField`, then `select` fields with the class `field`, in one row above the list and without a frame. They are kept in the address with `useUrlState`, so that a reload or a shared link shows the same list.
- **Buttons:** the classes `btn`, `btn-sm` for rows, and `btn-primary`, `btn-warn`, or `btn-danger`. One filled button for the main action of a page or dialog. All others have an outline. Red text on an outline refuses or turns something off. Filled red ends a session, and confirms what cannot be undone.
- **More actions:** `Menu`, for what people need less often. A row has at most two buttons and a menu.
- **Dialogs:** `Dialog`, with labels above the fields, a problem above the buttons, and the main action last. Never open one from another.
- **Messages:** `Notice`, at the top of the page.
- **States:** a dot and a word, from `StatusBadge`.
- **Badges:** only for what somebody must notice: Tier 0, an account without MFA, an emergency, a paused target. Everything else is plain text.
- **Key numbers:** `Figures`, in one frame. Always with a note that puts the number into proportion.
- **Panels:** one frame, never a frame inside a frame. Divide the inside with fine lines.
- **Sessions:** `SessionFrame` for an open session and `PlayerBar` for a recording. The terminal of someone else keeps its own size in characters. Only the text gets smaller or larger.
- **Shadow:** only for menus and dialogs, which float.

## Motion

120 ms colour changes on hover, and nothing else moves. The focus ring appears at once. With reduced motion, nothing moves at all.

## Words

Write for someone in a hurry who does not know the inside of Sliprail. Use Australian English, short sentences, and the words that people use: "ticket needed", not "ticket mandatory". Say what happened and what to do next. Do not use em dashes. Never claim more than the software does.

- Leave out text that nobody needs to act. A page has no introduction, and a field has help only if people get it wrong without it.
- Show each fact once on a page.
- One word for each thing: person, target, request, session, recording, credential, alert, emergency access.
- Name the action on the button: "End session", not "Confirm".
- No slogans, no invented numbers, and no separators such as "|" between words. Use a comma or a new line.
- An empty list says what will appear there.
