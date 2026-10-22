# Gateway localization

The web interface supports English (`en`), Russian (`ru`), international Spanish
(`es`), and Modern Standard Arabic (`ar`). English is the public default. Browser
language, `Accept-Language`, and legacy browser-global language storage do not
change unprefixed public pages.

Public links select a language explicitly: `/ru/`, `/es/`, `/ar/`, and localized
paths such as `/es/docs`, `/ar/login`, and `/ru/app?view=rules`. Existing explicit
`?lang=` links remain compatible. Navigation preserves the selected language,
query parameters and fragments. API URLs, artifacts, identifiers, and registered
OAuth callbacks are not localized. OAuth registrations continue to use `/login`.

Signed-in users choose their default dashboard language in **Account → Settings**.
This applies to administrators, organization members, and individual workspaces.
The preference belongs to the verified account, not a tenant or browser. An
explicit locale URL overrides only that visit. Saving in Settings removes that
view override and reloads the dashboard with the account default. An unset
preference is English. Public demos can preview a language without saving an
account preference.

`GET` and `PUT /api/user/preferences` use the existing authenticated session and
return `{ "language": "en|ru|es|ar" }`. Responses and browser requests are uncached.
The database migration is **0044_user_preferences.sql**. Read failures remain
visible, disable saving until a successful retry, and never masquerade as loaded
preferences. Save failures do not report success. A session change during page
loading shows a Retry action instead of repeatedly renewing sessions across tabs.
A stale Settings form never saves with another account’s credential. Signing out
preserves only an explicit locale link, not the departing account’s default.
Backend tests cover provider identity separation, account isolation,
database persistence and concurrent
updates. Reading an unset preference does not create a row.

Arabic pages set `lang="ar" dir="rtl"`. Logical spacing and panel positioning
follow the document direction; drawer resizing follows the visible edge. Code,
URLs, email addresses, and technical identifiers retain their original direction.
User-entered prose uses automatic direction. Numbers, relative dates and counts
use locale-aware formatting. Translations preserve the distinction between
configured and effective actions, published policies, staged changes and drafts.
Opaque security verdicts, tool identifiers and customer content are not rewritten.

The self-hosted Noto Sans Arabic variable font is distributed under SIL OFL 1.1.
The source is Google Fonts at commit
`47d54ca1ebb14fd864695f1d39dc734f39017c33`, directory `ofl/notosansarabic`.
The original TTF is used without conversion:

- `assets/fonts/noto-sans-arabic.ttf`: SHA-256 `63111b5b2e074dd48cc67692e0a2726d86ee94c1c37fe8598257b7b4e87e869e`
- `assets/fonts/noto-sans-arabic-OFL.txt`: SHA-256 `07fc70bfeb985cc1a87a8587d0a0c80bab11c86c9dc3fd95b6f0cb332f983e96`

AI rule creation displays proposals and explanations in the selected language,
but its governed instruction parser currently requires English. The UI states
this before submission and retains an English example. The manual rule editor
is localized. This change does not broaden the parser’s action, negation or
scope authority; ambiguous instructions still require clarification and all
proposals remain drafts for human review.

Public Spanish and Arabic pages are generated from the English sources and
reviewed catalogs in `webdemo/locales/public*.json`. After editing those sources,
run `python3 scripts/localize-public.py` and
`python3 -m unittest discover -s scripts -p test_localize_public.py`, then review
the rendered pages in both languages. Machine identifiers and policy examples
remain literal.

The deployment gate is unchanged: localization is stacked on the Bypass branding
candidate. The new canonical hostname must have DNS, TLS and identity-provider
configuration verified before the combined candidate can be deployed.
