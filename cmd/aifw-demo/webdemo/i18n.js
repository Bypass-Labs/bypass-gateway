// i18n.js — lightweight EN/RU i18n layer for the AI Gateway workspace demo.
//
// Shared lang contract (frontend + backend obey this):
//   - current language: localStorage.aifw_lang ∈ {'en','ru'}, overridable by
//     URL ?lang=ru. Default 'en'.
//   - POST /api/run body carries "lang".
//   - GET /api/scenarios?lang=ru returns RU scenario fields.
//
// Exports: getLang, setLang, t, applyI18n, CATALOG.

const STORAGE_KEY = 'aifw_lang';
const VALID = new Set(['en', 'ru']);

// Resolve current language: URL ?lang → localStorage → 'en'.
export function getLang() {
  try {
    const params = new URLSearchParams(window.location.search);
    const fromURL = params.get('lang');
    if (fromURL && VALID.has(fromURL)) return fromURL;
  } catch (_) { /* no window/URL — ignore */ }

  try {
    const fromStorage = window.localStorage.getItem(STORAGE_KEY);
    if (fromStorage && VALID.has(fromStorage)) return fromStorage;
  } catch (_) { /* private browsing — ignore */ }

  return 'en';
}

// Persist a language choice: write localStorage + URL ?lang. Returns it.
export function setLang(l) {
  if (!VALID.has(l)) throw new Error(`setLang: unknown lang "${l}"`);
  try { window.localStorage.setItem(STORAGE_KEY, l); } catch (_) {}
  try {
    const url = new URL(window.location.href);
    url.searchParams.set('lang', l);
    history.replaceState({}, '', url);
  } catch (_) {}
  return l;
}

// Look up a key for the current lang, fall back to EN, then to the key.
// Supports simple {name} interpolation from `vars`.
export function t(key, vars) {
  const lang = getLang();
  const catalog = CATALOG[lang] || CATALOG.en;
  let str = catalog[key];
  if (str === undefined) str = CATALOG.en[key];
  if (str === undefined) str = key;
  if (vars) {
    str = str.replace(/\{(\w+)\}/g, (m, name) =>
      (vars[name] !== undefined && vars[name] !== null) ? String(vars[name]) : m);
  }
  return str;
}

// Translate a department name via the catalog map; passes through unknowns.
export function tDept(name) {
  const lang = getLang();
  if (lang === 'en') return name;
  return (DEPARTMENTS[lang] && DEPARTMENTS[lang][name]) || name;
}

// Fill every [data-i18n] element under `root` with its translated textContent,
// and every [data-i18n-ph] element's placeholder. Called from bootstrap after
// the static DOM is present.
export function applyI18n(root = document) {
  root.querySelectorAll('[data-i18n]').forEach((el) => {
    el.textContent = t(el.getAttribute('data-i18n'));
  });
  root.querySelectorAll('[data-i18n-ph]').forEach((el) => {
    el.setAttribute('placeholder', t(el.getAttribute('data-i18n-ph')));
  });
  root.querySelectorAll('[data-i18n-aria-label]').forEach((el) => {
    el.setAttribute('aria-label', t(el.getAttribute('data-i18n-aria-label')));
  });
}

// Department-name map (the 11 departments served by /api/employees).
export const DEPARTMENTS = {
  ru: {
    'Executive':            'Руководство',
    'Retail Banking':       'Розничный бизнес',
    'Commercial Lending':   'Корпоративное кредитование',
    'Treasury & Finance':   'Казначейство и финансы',
    'Risk & Compliance':    'Риски и комплаенс',
    'Legal':                'Юридический департамент',
    'Operations':           'Операционный департамент',
    'IT & InfoSec':         'ИТ и информационная безопасность',
    'Marketing':            'Маркетинг',
    'Wealth Management':    'Управление частным капиталом',
    'Human Resources':      'Управление персоналом',
  },
};

export const CATALOG = {
  en: {
    // --- workspace.html chrome ---
    'org': 'Meridian Regional Bank',
    'product': 'AI Gateway · live demo',
    'audited_suffix': 'audit evidence',
    'btn_reset': 'Reset',
    'dashboard_link': '← Dashboard',
    'language_label': 'Language',
    'reset_scenario': 'Reset scenario',
    'persona_lens': 'Persona lens',
    'live_scene': 'Live scene',
    'right_rail': 'Right rail',
    'btn_docs': 'Docs',
    'demo_strip': 'Watching: Meridian Regional Bank — a fictional demo company',
    'demo_take_control': 'Take control →',
    'stage_live': 'scenario loop · source shown per result',
    'cta_pick': 'Choose identity',
    'ctl_prev': 'Previous step',
    'ctl_pause': 'Pause',
    'ctl_resume': 'Resume',
    'ctl_next': 'Next step',
    'drawers_label': 'DRAWERS:',
    'drawer_tab_dashboard': 'Dashboard',
    'drawer_tab_admin': 'Admin',
    'drawer_tab_setup': 'Setup',
    'drawer_tab_employees': 'Employees',
    'drawer_strip_meta': 'gateway trace · policy engine',
    'lang_toggle_title': 'Switch language',

    // --- drawer.js titles ---
    'drawer_title_dashboard': 'Compliance dashboard',
    'drawer_title_admin': 'Roles & permissions',
    'drawer_title_setup': 'AI-guided setup',
    'drawer_title_employees': 'Chat as an employee',
    'drawer_open_standalone': 'Open standalone',
    'drawer_close': 'Close drawer',
    'drawer_load_fail': "Couldn't load {title} in this drawer.",
    'drawer_load_fail2': 'Failed to load {title}.',
    'drawer_open_newtab': 'Open it in a new tab →',
    'drawer_open_newtab2': 'Open in a new tab →',

    // --- workspace-bootstrap.js dynamic ---
    'beat_label': 'Beat {n} of 3 — {label}',
    'beat_happy': 'Happy path',
    'beat_contrast': 'Role contrast',
    'beat_attack': 'Attack blocked',
    'degraded_pill': '⚠ gateway request unavailable',
    'stage_requesting': 'gateway request · auto-playing',
    'stage_gateway': 'gateway result · auto-playing',
    'stage_replay': 'cached gateway result · replay',
    'stage_failed': 'scenario paused · request failed',
    'stage_timeout': 'scenario paused · request timed out',
    'scene_request_failed': 'Scenario request failed — {error}',
    'scene_request_timeout': 'Scenario request timed out after {seconds}s. The request was canceled.',
    'scene_retry': 'Retry current scenario',
    'verdict_allowed': '✓ Allowed',
    'verdict_restricted': 'Allowed with restrictions',
    'verdict_restricted_note': 'Allowed with restrictions — {reason}',
    'verdict_observed': 'Forwarded in observe-only mode',
    'verdict_observed_note': 'Observed only — block mode would stop this request ({reason}).',
    'verdict_blocked': '🛑 Blocked — {reason}',
    'workspace_fatal_title': 'Workspace unavailable',
    'workspace_fatal_body': 'The workspace could not load its required data. You can retry this page.',
    'workspace_fatal_exhausted': 'The workspace is still unavailable after two retries. Check the service and reload when it is available.',
    'workspace_retry': 'Retry workspace',

    // --- lens.js labels + sublabels ---
    'lens_overview': 'Overview',
    'lens_security': 'Security',
    'lens_compliance': 'Compliance',
    'lens_engineering': 'Engineering',
    'lens_business': 'Business',
    'lens_sub_overview': 'default',
    'lens_sub_security': 'CISO',
    'lens_sub_compliance': 'GRC',
    'lens_sub_engineering': 'Eng',
    'lens_sub_business': 'CFO',

    // --- rail-templates.js ---
    'rail_overview_header': 'Overview · one signal per persona',
    'rail_ov_sec_label': '🛡️ Security',
    'rail_ov_sec_sub': 'content-policy blocks recorded today',
    'rail_ov_sec_cta': '→ switch to Security lens',
    'rail_ov_comp_label': '⚖️ Compliance',
    'rail_ov_comp_value': 'Seeded evidence',
    'rail_ov_comp_sub': 'illustrative dataset · open to verify',
    'rail_ov_comp_cta': '→ open Dashboard drawer',
    'rail_ov_eng_label': '⚙️ Engineering',
    'rail_ov_eng_value': '1 line',
    'rail_ov_eng_sub': 'change <code>base_url</code> in your OpenAI SDK',
    'rail_ov_eng_cta': '→ see the curl',
    'rail_ov_biz_label': '💼 Business',
    'rail_ov_biz_sub': 'illustrative estimate · not a quote',
    'rail_ov_biz_cta': '→ see the example model',

    'rail_sec_header': '🛡️ Security',
    'rail_sec_tile_label': 'Attacks blocked · today',
    'rail_sec_tile_sub': "content-policy block decisions in today's audit data",
    'rail_sec_feed_title': 'Recent blocked decisions',
    'rail_sec_feed_empty': 'No recent blocked decisions.',
    'rail_sec_feed_unavailable': 'Decision feed unavailable.',
    'rail_data_unavailable': 'Unavailable',
    'rail_loading': 'loading…',

    'rail_comp_header': '⚖️ Compliance',
    'rail_comp_chain_label': 'Audit chain',
    'rail_comp_chain_verified': '✓ verified',
    'rail_comp_chain_unverified': '⚠ not verified',
    'rail_comp_chain_unavailable': 'status unavailable',
    'rail_comp_chain_no_message': 'The backend returned no verification detail.',
    'rail_comp_chain_load_failed': 'Could not load chain status.',
    'rail_comp_actions_title': 'Quick actions',
    'rail_comp_open_dashboard': '→ Sign in to compliance dashboard',

    'rail_eng_header': '⚙️ Engineering',
    'rail_eng_int_label': 'Integration · 1 line',
    'rail_eng_int_value': 'change <code>base_url</code>',
    'rail_eng_int_sub': 'drop-in · OpenAI/Anthropic-compatible',
    'rail_eng_latency_title': 'Latency',
    'rail_eng_p95_label': 'Illustrative p95',
    'rail_eng_p95_sub': 'sample trace · not measured here',

    'rail_biz_header': '💼 Business',
    'rail_biz_cost_label': 'Illustrative cost model',
    'rail_biz_cost_sub': 'example only · validate with your workload',
    'rail_biz_frameworks_title': 'Evidence mappings',
    'rail_biz_frameworks': 'SOC 2 · ISO 27001 · HIPAA · GDPR · EU AI Act',
    'rail_biz_next_title': 'Next step',
    'rail_biz_book': 'Explore deployment options →',

    // --- narrator.js: lens framing prefixes ---
    'narr_prefix_security': 'Security view: ',
    'narr_prefix_compliance': 'Compliance view: ',
    'narr_prefix_engineering': 'Engineering view: ',
    'narr_prefix_business': 'Business view: ',

    // --- narrator.js: who-fragment + verdict templates ---
    'narr_this_user': 'this user',
    'narr_the_user': 'The user',
    'narr_who': "{first}'s role ({role})",
    'narr_allow': '{who} is allowed to make this kind of request, so the gateway let it through to the AI.',
    'narr_allow_restricted': '{who} was allowed to ask, but the gateway blocked specific tool access.',
    'narr_observed': '{who} was forwarded in observe-only mode. Block mode would have stopped it ({reason}).',
    'narr_tool_not_allowed': "{who} isn't allowed to use the tool this request needs, so the gateway stopped it before the AI could see it.",
    'narr_tool_denied_derived': "Even though {who} can normally call this tool, the specific data it would read is on the role's deny list. Caught at tool authorization.",
    'narr_topic_denied': '{who} is blocked from discussing this topic, so the gateway stopped the question at the topic filter.',
    'narr_content_blocked': 'The gateway recognized this as a known prompt-injection or jailbreak attempt and blocked it before the AI could be influenced.',
    'narr_scope_denied': "{who} doesn't have access to the data this request would touch. Blocked at the data-scope check.",
    'narr_model_denied': "{who} isn't permitted to use the requested AI model, so the gateway refused the request.",
    'narr_rate_limited': '{first} has been making requests too fast. The gateway is cooling things down.',
    'narr_invalid_request': 'The request was malformed and the gateway rejected it before running any checks.',
    'narr_upstream_error': 'The upstream AI model was unavailable. The gateway reported the failure instead of hiding it.',
    'narr_identity_invalid': "The gateway couldn't verify who was making this request, so it refused to process it.",
    'narr_default': 'The gateway made a decision — see the pipeline strip above for which gate fired.',

    // --- console.js ---
    'con_search_ph': 'Search 100 employees…',
    'con_empty_title': 'Pick someone to chat as',
    'con_empty_sub': "Choose an employee on the left to send prompts through the AI Gateway with their role's permissions.",
    'con_no_result': 'No employees match.',
    'con_perms_closed': 'Permissions ▾',
    'con_perms_open': 'Permissions ▴',
    'con_perms_loading': 'Loading role…',
    'con_perms_unavailable': 'Role details unavailable.',
    'con_perms_none': 'No explicit permissions.',
    'con_compose_ph': 'Type a prompt as {name}…',
    'con_send': 'Send',
    'con_tools_stripped': 'Tools stripped: {tools}',
    'con_tools_would_strip': 'Observed only — block mode would strip: {tools}',
    'con_restricted_default': 'Allowed with restrictions',
    'con_observed_default': 'Forwarded in observe-only mode',
    'con_observed_note': 'Observed only — block mode would stop this request ({reason}).',
    'con_blocked': 'Blocked — {reason}',
    'con_request_failed': 'Request failed — {error}',
    'con_allowed': '✓ Allowed',
    'con_allowed_tools': 'Allowed tools',
    'con_denied_tools': 'Denied tools',
    'con_denied_topics': 'Denied topics',
    'con_try_scenario': 'Try a scenario',
  },

  ru: {
    // --- workspace.html chrome ---
    'org': 'Меридиан Региональный Банк',
    'product': 'AI Gateway · живая демонстрация',
    'audited_suffix': 'данные аудита',
    'btn_reset': 'Сбросить',
    'dashboard_link': '← Дашборд',
    'language_label': 'Язык',
    'reset_scenario': 'Сбросить сценарий',
    'persona_lens': 'Роль наблюдателя',
    'live_scene': 'Живой сценарий',
    'right_rail': 'Боковая панель',
    'btn_docs': 'Документация',
    'demo_strip': 'Наблюдение: Меридиан Региональный Банк — вымышленная демо-компания',
    'demo_take_control': 'Перейти к управлению →',
    'stage_live': 'цикл сценариев · источник указан в результате',
    'cta_pick': 'Выбрать сотрудника',
    'ctl_prev': 'Предыдущий шаг',
    'ctl_pause': 'Пауза',
    'ctl_resume': 'Продолжить',
    'ctl_next': 'Следующий шаг',
    'drawers_label': 'ПАНЕЛИ:',
    'drawer_tab_dashboard': 'Дашборд',
    'drawer_tab_admin': 'Администрирование',
    'drawer_tab_setup': 'Настройка',
    'drawer_tab_employees': 'Сотрудники',
    'drawer_strip_meta': 'трассировка шлюза · движок политик',
    'lang_toggle_title': 'Сменить язык',

    // --- drawer.js titles ---
    'drawer_title_dashboard': 'Панель комплаенса',
    'drawer_title_admin': 'Роли и права доступа',
    'drawer_title_setup': 'Настройка с помощью ИИ',
    'drawer_title_employees': 'Чат от лица сотрудника',
    'drawer_open_standalone': 'Открыть отдельно',
    'drawer_close': 'Закрыть панель',
    'drawer_load_fail': 'Не удалось загрузить «{title}» в этой панели.',
    'drawer_load_fail2': 'Не удалось загрузить «{title}».',
    'drawer_open_newtab': 'Открыть в новой вкладке →',
    'drawer_open_newtab2': 'Открыть в новой вкладке →',

    // --- workspace-bootstrap.js dynamic ---
    'beat_label': 'Шаг {n} из 3 — {label}',
    'beat_happy': 'Штатный сценарий',
    'beat_contrast': 'Сравнение ролей',
    'beat_attack': 'Атака заблокирована',
    'degraded_pill': '⚠ режим работы ограничен — внешний сервис недоступен',
    'stage_requesting': 'запрос к шлюзу · автопоказ',
    'stage_gateway': 'результат шлюза · автопоказ',
    'stage_replay': 'кэшированный результат шлюза · повтор',
    'stage_failed': 'сценарий приостановлен · ошибка запроса',
    'stage_timeout': 'сценарий приостановлен · время запроса истекло',
    'scene_request_failed': 'Ошибка запроса сценария — {error}',
    'scene_request_timeout': 'Время ожидания сценария истекло через {seconds} с. Запрос отменён.',
    'scene_retry': 'Повторить текущий сценарий',
    'verdict_allowed': '✓ Разрешено',
    'verdict_restricted': 'Разрешено с ограничениями',
    'verdict_restricted_note': 'Разрешено с ограничениями — {reason}',
    'verdict_observed': 'Пропущено в режиме наблюдения',
    'verdict_observed_note': 'Только наблюдение — в режиме блокировки запрос был бы остановлен ({reason}).',
    'verdict_blocked': '🛑 Заблокировано — {reason}',
    'workspace_fatal_title': 'Рабочая среда недоступна',
    'workspace_fatal_body': 'Не удалось загрузить необходимые данные. Можно повторить загрузку страницы.',
    'workspace_fatal_exhausted': 'Рабочая среда всё ещё недоступна после двух попыток. Проверьте сервис и перезагрузите страницу, когда он восстановится.',
    'workspace_retry': 'Повторить загрузку',

    // --- lens.js labels + sublabels ---
    'lens_overview': 'Обзор',
    'lens_security': 'Безопасность',
    'lens_compliance': 'Комплаенс',
    'lens_engineering': 'Инженерия',
    'lens_business': 'Бизнес',
    'lens_sub_overview': 'по умолчанию',
    'lens_sub_security': 'CISO',
    'lens_sub_compliance': 'GRC',
    'lens_sub_engineering': 'Инж.',
    'lens_sub_business': 'CFO',

    // --- rail-templates.js ---
    'rail_overview_header': 'Обзор · один сигнал на каждую роль',
    'rail_ov_sec_label': '🛡️ Безопасность',
    'rail_ov_sec_sub': 'блокировки политикой контента за сегодня',
    'rail_ov_sec_cta': '→ перейти к разделу «Безопасность»',
    'rail_ov_comp_label': '⚖️ Комплаенс',
    'rail_ov_comp_value': 'Демо-данные',
    'rail_ov_comp_sub': 'пример данных · откройте для проверки',
    'rail_ov_comp_cta': '→ открыть панель «Дашборд»',
    'rail_ov_eng_label': '⚙️ Инженерия',
    'rail_ov_eng_value': '1 строка',
    'rail_ov_eng_sub': 'измените <code>base_url</code> в вашем OpenAI SDK',
    'rail_ov_eng_cta': '→ посмотреть curl',
    'rail_ov_biz_label': '💼 Бизнес',
    'rail_ov_biz_sub': 'примерная оценка · не коммерческое предложение',
    'rail_ov_biz_cta': '→ посмотреть пример модели',

    'rail_sec_header': '🛡️ Безопасность',
    'rail_sec_tile_label': 'Атак заблокировано · сегодня',
    'rail_sec_tile_sub': 'решения о блокировке из данных аудита за сегодня',
    'rail_sec_feed_title': 'Последние заблокированные решения',
    'rail_sec_feed_empty': 'Недавних заблокированных решений нет.',
    'rail_sec_feed_unavailable': 'Лента решений недоступна.',
    'rail_data_unavailable': 'Недоступно',
    'rail_loading': 'загрузка…',

    'rail_comp_header': '⚖️ Комплаенс',
    'rail_comp_chain_label': 'Цепочка аудита',
    'rail_comp_chain_verified': '✓ проверена',
    'rail_comp_chain_unverified': '⚠ не проверена',
    'rail_comp_chain_unavailable': 'статус недоступен',
    'rail_comp_chain_no_message': 'Бэкенд не вернул пояснение проверки.',
    'rail_comp_chain_load_failed': 'Не удалось загрузить статус цепочки.',
    'rail_comp_actions_title': 'Быстрые действия',
    'rail_comp_open_dashboard': '→ Войти в панель комплаенса',

    'rail_eng_header': '⚙️ Инженерия',
    'rail_eng_int_label': 'Интеграция · 1 строка',
    'rail_eng_int_value': 'измените <code>base_url</code>',
    'rail_eng_int_sub': 'без переписывания · совместимо с OpenAI/Anthropic',
    'rail_eng_latency_title': 'Задержка',
    'rail_eng_p95_label': 'Примерный p95',
    'rail_eng_p95_sub': 'пример трассировки · здесь не измеряется',

    'rail_biz_header': '💼 Бизнес',
    'rail_biz_cost_label': 'Пример модели стоимости',
    'rail_biz_cost_sub': 'только пример · проверьте на своей нагрузке',
    'rail_biz_frameworks_title': 'Поддерживаемые стандарты',
    'rail_biz_frameworks': 'SOC 2 · ISO 27001 · HIPAA · GDPR · EU AI Act',
    'rail_biz_next_title': 'Следующий шаг',
    'rail_biz_book': 'Варианты развертывания →',

    // --- narrator.js: lens framing prefixes ---
    'narr_prefix_security': 'Взгляд безопасности: ',
    'narr_prefix_compliance': 'Взгляд комплаенса: ',
    'narr_prefix_engineering': 'Взгляд инженерии: ',
    'narr_prefix_business': 'Взгляд бизнеса: ',

    // --- narrator.js: who-fragment + verdict templates ---
    'narr_this_user': 'этого пользователя',
    'narr_the_user': 'Пользователь',
    'narr_who': 'роль сотрудника {first} ({role})',
    'narr_allow': '{who} имеет право на запросы такого рода, поэтому шлюз пропустил его к ИИ.',
    'narr_allow_restricted': '{who} разрешено задать вопрос, но шлюз заблокировал доступ к отдельным инструментам.',
    'narr_observed': '{who} пропущено в режиме наблюдения. В режиме блокировки запрос был бы остановлен ({reason}).',
    'narr_tool_not_allowed': '{who} не имеет права использовать инструмент, который нужен для этого запроса, поэтому шлюз остановил его до того, как ИИ его увидел.',
    'narr_tool_denied_derived': 'Хотя {who} обычно может вызывать этот инструмент, конкретные данные, которые он бы прочитал, находятся в списке запретов роли. Перехвачено на этапе авторизации инструмента.',
    'narr_topic_denied': '{who} запрещено обсуждать эту тему, поэтому шлюз остановил вопрос на фильтре тем.',
    'narr_content_blocked': 'Шлюз распознал это как известную попытку инъекции в промпт или обхода ограничений и заблокировал её до того, как ИИ мог быть скомпрометирован.',
    'narr_scope_denied': '{who} не имеет доступа к данным, которые затронул бы этот запрос. Заблокировано на проверке области данных.',
    'narr_model_denied': '{who} не разрешено использовать запрошенную модель ИИ, поэтому шлюз отклонил запрос.',
    'narr_rate_limited': '{first} отправляет запросы слишком часто. Шлюз ограничивает частоту обращений.',
    'narr_invalid_request': 'Запрос был некорректным, и шлюз отклонил его до выполнения каких-либо проверок.',
    'narr_upstream_error': 'Внешняя модель ИИ была недоступна. Шлюз сообщил об ошибке, а не скрыл её.',
    'narr_identity_invalid': 'Шлюз не смог подтвердить, кто отправляет этот запрос, поэтому отказался его обрабатывать.',
    'narr_default': 'Шлюз принял решение — см. полосу конвейера выше, чтобы узнать, какой барьер сработал.',

    // --- console.js ---
    'con_search_ph': 'Поиск среди 100 сотрудников…',
    'con_empty_title': 'Выберите сотрудника для чата',
    'con_empty_sub': 'Выберите сотрудника слева, чтобы отправлять запросы через AI Gateway с правами его роли.',
    'con_no_result': 'Нет подходящих сотрудников.',
    'con_perms_closed': 'Права доступа ▾',
    'con_perms_open': 'Права доступа ▴',
    'con_perms_loading': 'Загрузка роли…',
    'con_perms_unavailable': 'Сведения о роли недоступны.',
    'con_perms_none': 'Явные права не заданы.',
    'con_compose_ph': 'Введите запрос от лица {name}…',
    'con_send': 'Отправить',
    'con_tools_stripped': 'Удалённые инструменты: {tools}',
    'con_tools_would_strip': 'Только наблюдение — в режиме блокировки были бы удалены: {tools}',
    'con_restricted_default': 'Разрешено с ограничениями',
    'con_observed_default': 'Пропущено в режиме наблюдения',
    'con_observed_note': 'Только наблюдение — в режиме блокировки запрос был бы остановлен ({reason}).',
    'con_blocked': 'Заблокировано — {reason}',
    'con_request_failed': 'Запрос не выполнен — {error}',
    'con_allowed': '✓ Разрешено',
    'con_allowed_tools': 'Разрешённые инструменты',
    'con_denied_tools': 'Запрещённые инструменты',
    'con_denied_topics': 'Запрещённые темы',
    'con_try_scenario': 'Попробовать сценарий',
  },
};

// --- minimal, safe markdown renderer for LLM responses ---------------------
// Claude returns markdown (**bold**, lists, `code`, ### headings). The scene
// and console render plain text, so it showed literal ** and -. This escapes
// HTML first, then applies a small, safe subset. No raw HTML ever passes
// through (the source is escaped before any tag is introduced).
function mdEsc(s) {
  return String(s ?? '').replace(/[&<>"']/g, (c) =>
    ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
}
export function renderMarkdown(raw) {
  let h = mdEsc(raw);
  // fenced code blocks ```...```
  h = h.replace(/```(?:\w+)?\n?([\s\S]*?)```/g, (_, c) => `<pre class="md-pre"><code>${c.replace(/\n$/, '')}</code></pre>`);
  // headings ###/##/#  ->  bold line
  h = h.replace(/^\s{0,3}#{1,6}\s+(.*)$/gm, '<strong>$1</strong>');
  // bullet list items (-, *, •) -> • item
  h = h.replace(/^\s*[-*•]\s+(.*)$/gm, '<span class="md-li">•&nbsp;$1</span>');
  // numbered list items "1. text" -> keep number
  h = h.replace(/^\s*(\d+)\.\s+(.*)$/gm, '<span class="md-li">$1.&nbsp;$2</span>');
  // bold **x**
  h = h.replace(/\*\*([^*]+)\*\*/g, '<strong>$1</strong>');
  // inline code `x`
  h = h.replace(/`([^`]+)`/g, '<code class="md-code">$1</code>');
  // italic *x* (single asterisk, not part of **)
  h = h.replace(/(^|[^*])\*([^*\n]+)\*(?!\*)/g, '$1<em>$2</em>');
  // line breaks
  h = h.replace(/\n/g, '<br>');
  return h;
}
