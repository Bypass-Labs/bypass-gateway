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
preferences. Save failures do not report success. Backend tests cover provider
identity separation, account isolation, database persistence and concurrent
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

The deployment gate is unchanged: localization is stacked on the Bypass branding
candidate. The new canonical hostname must have DNS, TLS and identity-provider
configuration verified before the combined candidate can be deployed.
