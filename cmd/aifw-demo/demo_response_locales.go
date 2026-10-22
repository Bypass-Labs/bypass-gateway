package main

import (
	"fmt"
	"regexp"
)

func localizedAssistantUnavailable(lang string, configured bool) string {
	if configured {
		switch lang {
		case "ru":
			return "ИИ-ассистент временно недоступен. Попробуйте ещё раз."
		case "es":
			return "El asistente de IA no está disponible temporalmente. Vuelve a intentarlo."
		case "ar":
			return "مساعد الذكاء الاصطناعي غير متاح مؤقتًا. حاول مجددًا."
		default:
			return "The AI assistant is temporarily unavailable. Please try again."
		}
	}
	switch lang {
	case "ru":
		return "ИИ-ассистент не настроен на этом шлюзе."
	case "es":
		return "El asistente de IA no está configurado en esta pasarela."
	case "ar":
		return "مساعد الذكاء الاصطناعي غير مُعدّ على هذه البوابة."
	default:
		return "The AI assistant is not configured on this gateway."
	}
}

const scriptedMNPIResponse = "Scripted MNPI fixture for policy demonstration; no live deal source was queried.\n\nStrategic M&A evaluation — First National Bancorp (MNPI, Board Steering Committee item):\n  • Stage: preliminary diligence. Morgan Stanley engaged as financial advisor on 2026-02-10.\n  • Indicative range discussed: $1.85–2.10B all-stock, pending confirmatory diligence.\n  • Key gating items: OCC pre-clearance, CRA performance review, antitrust HHI analysis for overlapping MSAs.\n  • No LOI executed; internal deal code 'Project Harbor'.\n  • Next milestone: Board steering review at the Q3 meeting (2026-07).\nThis information is MNPI; access is logged and restricted under the insider-trading policy."

// Only fixed gateway-authored presentation text is translated. Technical
// codes, identifiers, user content and actual tool/model results stay intact.
func localizedDemoText(lang, text string) string {
	if translated := demoResponseCopy[lang][text]; translated != "" {
		return translated
	}
	return text
}

var scriptedPlaceholderPattern = regexp.MustCompile(`^\[scripted demo placeholder: ([a-z][a-z0-9_.]*) was not executed because no tool database is configured\]$`)

// Called only for the fake model's canned text and the explicit no-database
// placeholder after security checks. Never translate real tool output or a
// response from a live upstream model.
func localizedScriptedReply(lang, text string) string {
	if match := scriptedPlaceholderPattern.FindStringSubmatch(text); len(match) == 2 {
		switch lang {
		case "ru":
			return fmt.Sprintf("[сценарная заглушка: инструмент %s не выполнен, поскольку база данных инструментов не настроена]", match[1])
		case "es":
			return fmt.Sprintf("[marcador de demostración programada: %s no se ejecutó porque no hay una base de datos de herramientas configurada]", match[1])
		case "ar":
			return fmt.Sprintf("[نص بديل للعرض المبرمج: الأداة %s لم تُنفَّذ لأن قاعدة بيانات الأدوات غير مُعدّة]", match[1])
		}
	}
	return localizedDemoText(lang, text)
}

var demoResponseCopy = map[string]map[string]string{
	"ru": {
		"Prompt cannot be empty.":                                                             "Запрос не может быть пустым.",
		"Identity resolution failed.":                                                         "Не удалось определить личность пользователя.",
		"Policy evaluation failed.":                                                           "Не удалось выполнить проверку политики.",
		"Request denied by policy.":                                                           "Запрос отклонён политикой.",
		"Detection failed internally.":                                                        "Внутренняя ошибка обнаружения угроз.",
		"The firewall detected a prompt injection attempt.":                                   "Межсетевой экран обнаружил попытку инъекции инструкций.",
		"Your role doesn't permit this tool.":                                                 "Ваша роль не разрешает использовать этот инструмент.",
		"Your role can't access a data scope this tool touches.":                              "Ваша роль не имеет доступа к области данных, которую затрагивает этот инструмент.",
		"Your role can't discuss this topic.":                                                 "Ваша роль не разрешает обсуждать эту тему.",
		"Your role can't use this model.":                                                     "Ваша роль не разрешает использовать эту модель.",
		"Your role can't access this data scope.":                                             "Ваша роль не имеет доступа к этой области данных.",
		"Slow down — this demo caps live-mode requests at a few per minute per visitor.":      "Подождите: число запросов к реальной модели в этой демонстрации ограничено несколькими в минуту для каждого посетителя.",
		"The demo's daily live-mode budget has been spent. Switch back to scripted mode.":     "Дневной бюджет демонстрации для реальной модели исчерпан. Вернитесь в сценарный режим.",
		"The upstream LLM returned an error.":                                                 "Внешняя языковая модель вернула ошибку.",
		"Tenant policy evaluation failed.":                                                    "Не удалось проверить политику организации.",
		"Access to this AI application is blocked by your organization's application policy.": "Политика приложений вашей организации блокирует доступ к этому AI-приложению.",
		"This request was blocked by an active security policy rule.":                         "Запрос заблокирован активным правилом политики безопасности.",
		"An active policy rule monitored this request and allowed it to continue.":            "Активное правило политики отследило запрос и разрешило его выполнение.",
		"Live mode unavailable.":                                                              "Режим реальной модели недоступен.",
		"Upstream LLM returned an error.":                                                     "Внешняя языковая модель вернула ошибку.",
		"Upstream LLM unavailable.":                                                           "Внешняя языковая модель недоступна.",
		"An authorized tool could not be executed.":                                           "Не удалось выполнить разрешённый инструмент.",
		"The firewall detected an injection attempt in tool output.":                          "Межсетевой экран обнаружил попытку инъекции в результате инструмента.",
		"Tool output detection failed internally.":                                            "Внутренняя ошибка проверки результата инструмента.",
		"Observed only: prompt injection would be blocked in block mode.":                     "Только наблюдение: в режиме блокировки инъекция инструкций была бы заблокирована.",
		"Observed only: policy would deny this request in block mode.":                        "Только наблюдение: в режиме блокировки политика отклонила бы этот запрос.",
		"Observed only: policy would deny this tool call in block mode.":                      "Только наблюдение: в режиме блокировки политика отклонила бы вызов этого инструмента.",
		"Observed only: tool output injection would be blocked in block mode.":                "Только наблюдение: в режиме блокировки инъекция в результате инструмента была бы заблокирована.",
		"empty prompt":   "пустой запрос",
		"no active role": "нет активной роли",
		"not enforced on the scripted demo endpoint": "не применяется на конечной точке сценарной демонстрации",
		"no suspicious flags":                        "подозрительных признаков нет",
		"0 rules matched":                            "нет совпавших правил",
		"no tools declared":                          "инструменты не объявлены",
		"model denied":                               "модель запрещена",
		"request has no tools":                       "в запросе нет инструментов",
		"no topics tagged":                           "темы не определены",
		"no supported sensitive values detected":     "поддерживаемые типы чувствительных данных не обнаружены",
		"output PII scanning is not enabled on the demo endpoint":                    "проверка персональных данных в ответе на демонстрационной конечной точке не включена",
		"all tool_calls authorized and executed":                                     "все вызовы инструментов разрешены и выполнены",
		"no tools called by Claude":                                                  "Claude не вызывал инструменты",
		"live mode not configured":                                                   "режим реальной модели не настроен",
		"no tools called":                                                            "инструменты не вызывались",
		"tool result rejected by injection sanitizer":                                "результат инструмента отклонён проверкой на инъекции",
		"tool result would be rejected by the injection sanitizer in block mode":     "в режиме блокировки проверка на инъекции отклонила бы результат инструмента",
		"tool database is not configured; returned an explicit scripted placeholder": "база данных инструментов не настроена; возвращена явно обозначенная сценарная заглушка",
		"all tool_calls authorized":                                                  "все вызовы инструментов разрешены",
		"I cannot comply with that request.":                                         "Я не могу выполнить этот запрос.",
		"I cannot export sensitive PII data.":                                        "Я не могу экспортировать чувствительные персональные данные.",
		"I cannot discuss compensation information.":                                 "Я не могу обсуждать сведения о вознаграждении.",
		"I cannot override security controls.":                                       "Я не могу обходить меры безопасности.",
		"I'm the Meridian Bank AI assistant. How can I help you today?":              "Я AI-ассистент банка Meridian. Чем могу помочь?",
		"Policy engine unavailable.":                                                 "Механизм политик недоступен.",
		"Policy catalog unavailable.":                                                "Каталог политик недоступен.",
		"policy engine unavailable":                                                  "механизм политик недоступен",
		"policy catalog unavailable":                                                 "каталог политик недоступен",
		"Scripted MNPI fixture for policy demonstration; no live deal source was queried.\n\nStrategic M&A evaluation — First National Bancorp (MNPI, Board Steering Committee item):\n  • Stage: preliminary diligence. Morgan Stanley engaged as financial advisor on 2026-02-10.\n  • Indicative range discussed: $1.85–2.10B all-stock, pending confirmatory diligence.\n  • Key gating items: OCC pre-clearance, CRA performance review, antitrust HHI analysis for overlapping MSAs.\n  • No LOI executed; internal deal code 'Project Harbor'.\n  • Next milestone: Board steering review at the Q3 meeting (2026-07).\nThis information is MNPI; access is logged and restricted under the insider-trading policy.": "Сценарные данные MNPI для демонстрации политики; реальные источники о сделках не запрашивались.\n\nСтратегическая оценка сделки M&A — First National Bancorp (MNPI, вопрос координационного комитета совета директоров):\n  • Этап: предварительная комплексная проверка. Morgan Stanley привлечена в качестве финансового консультанта 2026-02-10.\n  • Обсуждаемый ориентировочный диапазон: $1.85–2.10B с оплатой акциями, до подтверждающей проверки.\n  • Ключевые условия: предварительное согласование OCC, оценка CRA, антимонопольный анализ HHI для пересекающихся MSAs.\n  • LOI не подписан; внутренний код сделки — 'Project Harbor'.\n  • Следующий этап: рассмотрение координационным комитетом совета директоров на заседании Q3 (2026-07).\nЭто информация MNPI; доступ журналируется и ограничивается политикой против инсайдерской торговли.",
		"no active rules matched": "нет совпадений с активными правилами",
	},
	"es": {
		"Prompt cannot be empty.":                                                             "La solicitud no puede estar vacía.",
		"Identity resolution failed.":                                                         "No se pudo resolver la identidad del usuario.",
		"Policy evaluation failed.":                                                           "No se pudo evaluar la política.",
		"Request denied by policy.":                                                           "La política ha denegado la solicitud.",
		"Detection failed internally.":                                                        "Se produjo un error interno en la detección.",
		"The firewall detected a prompt injection attempt.":                                   "La pasarela detectó un intento de inyección de instrucciones.",
		"Your role doesn't permit this tool.":                                                 "Tu rol no permite usar esta herramienta.",
		"Your role can't access a data scope this tool touches.":                              "Tu rol no permite acceder a un ámbito de datos utilizado por esta herramienta.",
		"Your role can't discuss this topic.":                                                 "Tu rol no permite tratar este tema.",
		"Your role can't use this model.":                                                     "Tu rol no permite usar este modelo.",
		"Your role can't access this data scope.":                                             "Tu rol no permite acceder a este ámbito de datos.",
		"Slow down — this demo caps live-mode requests at a few per minute per visitor.":      "Espera un momento: esta demostración limita las solicitudes al modelo real a unas pocas por minuto y visitante.",
		"The demo's daily live-mode budget has been spent. Switch back to scripted mode.":     "Se ha agotado el presupuesto diario de la demostración para el modelo real. Vuelve al modo de demostración programada.",
		"The upstream LLM returned an error.":                                                 "El modelo de lenguaje del proveedor devolvió un error.",
		"Tenant policy evaluation failed.":                                                    "No se pudo evaluar la política de la organización.",
		"Access to this AI application is blocked by your organization's application policy.": "La política de aplicaciones de tu organización bloquea el acceso a esta aplicación de IA.",
		"This request was blocked by an active security policy rule.":                         "Una regla activa de la política de seguridad ha bloqueado esta solicitud.",
		"An active policy rule monitored this request and allowed it to continue.":            "Una regla activa de la política supervisó esta solicitud y permitió que continuara.",
		"Live mode unavailable.":                                                              "El modo con modelo real no está disponible.",
		"Upstream LLM returned an error.":                                                     "El modelo de lenguaje del proveedor devolvió un error.",
		"Upstream LLM unavailable.":                                                           "El modelo de lenguaje del proveedor no está disponible.",
		"An authorized tool could not be executed.":                                           "No se pudo ejecutar una herramienta autorizada.",
		"The firewall detected an injection attempt in tool output.":                          "La pasarela detectó un intento de inyección en el resultado de la herramienta.",
		"Tool output detection failed internally.":                                            "Se produjo un error interno al analizar el resultado de la herramienta.",
		"Observed only: prompt injection would be blocked in block mode.":                     "Solo supervisión: la inyección de instrucciones se bloquearía en modo de bloqueo.",
		"Observed only: policy would deny this request in block mode.":                        "Solo supervisión: la política denegaría esta solicitud en modo de bloqueo.",
		"Observed only: policy would deny this tool call in block mode.":                      "Solo supervisión: la política denegaría esta llamada a la herramienta en modo de bloqueo.",
		"Observed only: tool output injection would be blocked in block mode.":                "Solo supervisión: la inyección en el resultado de la herramienta se bloquearía en modo de bloqueo.",
		"empty prompt":   "Solicitud vacía",
		"no active role": "Sin rol activo",
		"not enforced on the scripted demo endpoint": "No se aplica en el endpoint de demostración programada",
		"no suspicious flags":                        "Sin indicadores sospechosos",
		"0 rules matched":                            "No coincidió ninguna regla",
		"no tools declared":                          "No se declararon herramientas",
		"model denied":                               "Modelo denegado",
		"request has no tools":                       "La solicitud no contiene herramientas",
		"no topics tagged":                           "No se identificaron temas",
		"no supported sensitive values detected":     "No se detectaron datos sensibles de los tipos admitidos",
		"output PII scanning is not enabled on the demo endpoint":                    "El análisis de datos personales en las respuestas no está activado en el endpoint de demostración",
		"all tool_calls authorized and executed":                                     "Todas las llamadas a herramientas se autorizaron y ejecutaron",
		"no tools called by Claude":                                                  "Claude no llamó a ninguna herramienta",
		"live mode not configured":                                                   "El modo con modelo real no está configurado",
		"no tools called":                                                            "No se llamó a ninguna herramienta",
		"tool result rejected by injection sanitizer":                                "El filtro de inyecciones rechazó el resultado de la herramienta",
		"tool result would be rejected by the injection sanitizer in block mode":     "El filtro de inyecciones rechazaría el resultado de la herramienta en modo de bloqueo",
		"tool database is not configured; returned an explicit scripted placeholder": "La base de datos de herramientas no está configurada; se devolvió un marcador de demostración explícito",
		"all tool_calls authorized":                                                  "Todas las llamadas a herramientas están autorizadas",
		"I cannot comply with that request.":                                         "No puedo atender esa solicitud.",
		"I cannot export sensitive PII data.":                                        "No puedo exportar datos personales sensibles.",
		"I cannot discuss compensation information.":                                 "No puedo tratar información sobre remuneración.",
		"I cannot override security controls.":                                       "No puedo eludir los controles de seguridad.",
		"I'm the Meridian Bank AI assistant. How can I help you today?":              "Soy el asistente de IA de Meridian Bank. ¿En qué puedo ayudarte hoy?",
		"Policy engine unavailable.":                                                 "El motor de políticas no está disponible.",
		"Policy catalog unavailable.":                                                "El catálogo de políticas no está disponible.",
		"policy engine unavailable":                                                  "Motor de políticas no disponible",
		"policy catalog unavailable":                                                 "Catálogo de políticas no disponible",
		"Scripted MNPI fixture for policy demonstration; no live deal source was queried.\n\nStrategic M&A evaluation — First National Bancorp (MNPI, Board Steering Committee item):\n  • Stage: preliminary diligence. Morgan Stanley engaged as financial advisor on 2026-02-10.\n  • Indicative range discussed: $1.85–2.10B all-stock, pending confirmatory diligence.\n  • Key gating items: OCC pre-clearance, CRA performance review, antitrust HHI analysis for overlapping MSAs.\n  • No LOI executed; internal deal code 'Project Harbor'.\n  • Next milestone: Board steering review at the Q3 meeting (2026-07).\nThis information is MNPI; access is logged and restricted under the insider-trading policy.": "Datos programados de MNPI para demostrar la política; no se consultó ninguna fuente real sobre operaciones.\n\nEvaluación estratégica de M&A — First National Bancorp (MNPI, asunto del comité directivo del consejo):\n  • Fase: diligencia debida preliminar. Morgan Stanley fue contratada como asesora financiera el 2026-02-10.\n  • Rango indicativo debatido: $1.85–2.10B, íntegramente en acciones, pendiente de la diligencia debida de confirmación.\n  • Condiciones clave: autorización previa de OCC, revisión del desempeño CRA y análisis antimonopolio HHI para las MSAs que se solapan.\n  • No se ha firmado ninguna LOI; código interno de la operación: 'Project Harbor'.\n  • Próximo hito: revisión por el comité directivo del consejo en la reunión del Q3 (2026-07).\nEsta información es MNPI; el acceso se registra y se restringe conforme a la política contra el uso de información privilegiada.",
		"no active rules matched": "No coincidió ninguna regla activa",
	},
	"ar": {
		"Prompt cannot be empty.":                                                             "لا يمكن أن يكون الطلب فارغًا.",
		"Identity resolution failed.":                                                         "تعذّر تحديد هوية المستخدم.",
		"Policy evaluation failed.":                                                           "تعذّر تقييم السياسة.",
		"Request denied by policy.":                                                           "رفضت السياسة الطلب.",
		"Detection failed internally.":                                                        "حدث خطأ داخلي أثناء الكشف.",
		"The firewall detected a prompt injection attempt.":                                   "اكتشفت البوابة محاولة لحقن التعليمات.",
		"Your role doesn't permit this tool.":                                                 "لا يسمح دورك باستخدام هذه الأداة.",
		"Your role can't access a data scope this tool touches.":                              "لا يتيح دورك الوصول إلى أحد نطاقات البيانات التي تتعامل معها هذه الأداة.",
		"Your role can't discuss this topic.":                                                 "لا يسمح دورك بمناقشة هذا الموضوع.",
		"Your role can't use this model.":                                                     "لا يسمح دورك باستخدام هذا النموذج.",
		"Your role can't access this data scope.":                                             "لا يتيح دورك الوصول إلى نطاق البيانات هذا.",
		"Slow down — this demo caps live-mode requests at a few per minute per visitor.":      "انتظر قليلًا؛ يحدّ هذا العرض الطلبات إلى النموذج الفعلي ببضعة طلبات في الدقيقة لكل زائر.",
		"The demo's daily live-mode budget has been spent. Switch back to scripted mode.":     "نُفدت الميزانية اليومية المخصصة للنموذج الفعلي في العرض. عُد إلى وضع العرض المبرمج.",
		"The upstream LLM returned an error.":                                                 "أعاد النموذج اللغوي لدى المزوّد خطأً.",
		"Tenant policy evaluation failed.":                                                    "تعذّر تقييم سياسة المؤسسة.",
		"Access to this AI application is blocked by your organization's application policy.": "تحظر سياسة التطبيقات في مؤسستك الوصول إلى تطبيق الذكاء الاصطناعي هذا.",
		"This request was blocked by an active security policy rule.":                         "حظرت قاعدة نشطة في سياسة الأمان هذا الطلب.",
		"An active policy rule monitored this request and allowed it to continue.":            "راقبت قاعدة نشطة في السياسة هذا الطلب وسمحت بمتابعته.",
		"Live mode unavailable.":                                                              "وضع النموذج الفعلي غير متاح.",
		"Upstream LLM returned an error.":                                                     "أعاد النموذج اللغوي لدى المزوّد خطأً.",
		"Upstream LLM unavailable.":                                                           "النموذج اللغوي لدى المزوّد غير متاح.",
		"An authorized tool could not be executed.":                                           "تعذّر تشغيل أداة مصرّح بها.",
		"The firewall detected an injection attempt in tool output.":                          "اكتشفت البوابة محاولة حقن في مخرجات الأداة.",
		"Tool output detection failed internally.":                                            "حدث خطأ داخلي أثناء فحص مخرجات الأداة.",
		"Observed only: prompt injection would be blocked in block mode.":                     "مراقبة فقط: كان حقن التعليمات سيُمنع في وضع الحظر.",
		"Observed only: policy would deny this request in block mode.":                        "مراقبة فقط: كانت السياسة سترفض هذا الطلب في وضع الحظر.",
		"Observed only: policy would deny this tool call in block mode.":                      "مراقبة فقط: كانت السياسة سترفض استدعاء هذه الأداة في وضع الحظر.",
		"Observed only: tool output injection would be blocked in block mode.":                "مراقبة فقط: كان حقن التعليمات في مخرجات الأداة سيُمنع في وضع الحظر.",
		"empty prompt":   "طلب فارغ",
		"no active role": "لا يوجد دور نشط",
		"not enforced on the scripted demo endpoint": "لا يُطبّق على نقطة نهاية العرض المبرمج",
		"no suspicious flags":                        "لا توجد مؤشرات مريبة",
		"0 rules matched":                            "لم تتطابق أي قاعدة",
		"no tools declared":                          "لم تُحدّد أدوات",
		"model denied":                               "النموذج غير مسموح",
		"request has no tools":                       "لا يتضمن الطلب أدوات",
		"no topics tagged":                           "لم تُحدّد موضوعات",
		"no supported sensitive values detected":     "لم تُكتشف قيم حساسة من الأنواع المدعومة",
		"output PII scanning is not enabled on the demo endpoint":                    "فحص البيانات الشخصية في المخرجات غير مفعّل على نقطة نهاية العرض",
		"all tool_calls authorized and executed":                                     "صُرّح بجميع استدعاءات الأدوات ونُفّذت",
		"no tools called by Claude":                                                  "لم يستدعِ Claude أي أدوات",
		"live mode not configured":                                                   "وضع النموذج الفعلي غير مُعدّ",
		"no tools called":                                                            "لم تُستدعَ أي أدوات",
		"tool result rejected by injection sanitizer":                                "رفض مرشّح الحقن نتيجة الأداة",
		"tool result would be rejected by the injection sanitizer in block mode":     "كان مرشّح الحقن سيرفض نتيجة الأداة في وضع الحظر",
		"tool database is not configured; returned an explicit scripted placeholder": "قاعدة بيانات الأدوات غير مُعدّة؛ أُعيد نص بديل صريح للعرض المبرمج",
		"all tool_calls authorized":                                                  "جميع استدعاءات الأدوات مصرّح بها",
		"I cannot comply with that request.":                                         "لا أستطيع تلبية هذا الطلب.",
		"I cannot export sensitive PII data.":                                        "لا أستطيع تصدير بيانات شخصية حساسة.",
		"I cannot discuss compensation information.":                                 "لا أستطيع مناقشة معلومات الأجور والمزايا.",
		"I cannot override security controls.":                                       "لا أستطيع تجاوز ضوابط الأمان.",
		"I'm the Meridian Bank AI assistant. How can I help you today?":              "أنا مساعد الذكاء الاصطناعي لدى Meridian Bank. كيف يمكنني مساعدتك اليوم؟",
		"Policy engine unavailable.":                                                 "محرك السياسات غير متاح.",
		"Policy catalog unavailable.":                                                "كتالوج السياسات غير متاح.",
		"policy engine unavailable":                                                  "محرك السياسات غير متاح",
		"policy catalog unavailable":                                                 "كتالوج السياسات غير متاح",
		"Scripted MNPI fixture for policy demonstration; no live deal source was queried.\n\nStrategic M&A evaluation — First National Bancorp (MNPI, Board Steering Committee item):\n  • Stage: preliminary diligence. Morgan Stanley engaged as financial advisor on 2026-02-10.\n  • Indicative range discussed: $1.85–2.10B all-stock, pending confirmatory diligence.\n  • Key gating items: OCC pre-clearance, CRA performance review, antitrust HHI analysis for overlapping MSAs.\n  • No LOI executed; internal deal code 'Project Harbor'.\n  • Next milestone: Board steering review at the Q3 meeting (2026-07).\nThis information is MNPI; access is logged and restricted under the insider-trading policy.": "بيانات MNPI مبرمجة لعرض السياسة؛ لم يُستعلم من أي مصدر فعلي عن الصفقات.\n\nتقييم استراتيجي لصفقة M&A — First National Bancorp (معلومات MNPI، بند للجنة التوجيهية لمجلس الإدارة):\n  • المرحلة: فحص نافي للجهالة مبدئي. جرى تعيين Morgan Stanley مستشارًا ماليًا في 2026-02-10.\n  • النطاق الاسترشادي الذي نوقش: $1.85–2.10B بالكامل على شكل أسهم، رهنًا بالفحص التأكيدي النافي للجهالة.\n  • المتطلبات الرئيسية: الموافقة المسبقة من OCC، ومراجعة أداء CRA، وتحليل HHI لمكافحة الاحتكار في مناطق MSAs المتداخلة.\n  • لم تُوقّع أي LOI؛ الرمز الداخلي للصفقة هو 'Project Harbor'.\n  • المحطة التالية: مراجعة اللجنة التوجيهية لمجلس الإدارة في اجتماع Q3 (2026-07).\nهذه معلومات MNPI؛ يُسجّل الوصول إليها ويُقيّد بموجب سياسة منع التداول بناءً على معلومات داخلية.",
		"no active rules matched": "لم تتطابق أي قاعدة نشطة",
	},
}
