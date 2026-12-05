import { verifySession, json } from "../_auth.js";
const PRIVATE_HTML = "<div class=\"closed-head\"><h2>Закрытые условия контракта</h2><span class=\"confidential\">CONFIDENTIAL // LEVEL 04</span></div>\n   <article class=\"private-clause\"><h3>06 // Специальные обязательства</h3><p>Стороны согласовывают отдельный перечень специальных обязательств и назначают ответственных представителей. Содержание и объём обязательств фиксируются в приложении, подтверждённом обеими сторонами.</p></article>\n   <article class=\"private-clause\"><h3>07 // Ресурсное обеспечение</h3><p>Порядок предоставления ресурсов, комплектующих, материалов и иных согласованных средств определяется отдельной спецификацией. Любые изменения спецификации требуют подтверждения обеих сторон.</p></article>\n   <article class=\"private-clause\"><h3>08 // Порядок расчётов</h3><p>Финансовые условия, компенсации, взаимозачёты и предельные объёмы расходов устанавливаются в закрытом приложении к соглашению и не подлежат разглашению.</p></article>\n   <article class=\"private-clause\"><h3>09 // Приоритет и ответственность</h3><p>При возникновении противоречий стороны проводят закрытые консультации. До согласования решения действуют ранее утверждённые условия, если стороны письменно не установили иное.</p></article>\n   <article class=\"private-clause\"><h3>10 // Протокол закрытого взаимодействия</h3><p>Перечень контактных лиц, каналы связи, порядок подтверждения запросов и правила обращения с закрытыми материалами определяются отдельным протоколом.</p></article>";
export async function onRequestGet({ request, env }) {
  if (!env.SESSION_SECRET || !(await verifySession(request, env.SESSION_SECRET))) {
    return json({ error: "Требуется авторизация" }, 401);
  }
  return new Response(PRIVATE_HTML, {
    headers: {
      "Content-Type": "text/html; charset=utf-8",
      "Cache-Control": "no-store, private",
      "X-Content-Type-Options": "nosniff",
      "Vary": "Cookie"
    }
  });
}