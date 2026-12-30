// 화면·첨부파일·설정 창에서 동일한 검사 기준을 쓴다.
(() => {
  const { TYPES, tagFor, choicesFor, keyOf, clean } = globalThis.PromptShieldDetector;
  const defaults = { language: 'ko', mode: 'normal', aiFilter: true, fileReview: true, off: [], allowSend: true, sensitiveAlone: false, showBadge: true, countStats: true, disabledSites: [] };
  function policy(prefs) {
    const strict = prefs.mode === 'strict', welfare = strict || prefs.mode === 'welfare';
    return {
      strict, welfare, sensitiveAlone: welfare || prefs.sensitiveAlone,
      off: strict ? [] : prefs.off.filter((k) => !welfare || !['caseId', 'careId', 'sensitive'].includes(k)),
      allowSend: !strict && prefs.allowSend,
    };
  }
  function mayPass(prefs, found, uncertain = false) {
    const { strict, welfare, allowSend } = policy(prefs);
    if (strict && uncertain) return false;
    return !found.length || (allowSend && !found.some(({ type }) =>
      TYPES[type].hard || type === 'custom' || (welfare && ['sensitive', 'caseId'].includes(type))));
  }

  /** 확정 전에는 이 대화의 번호표에 쓰지 않는다. 한 문서의 성명부터 모두 확인한다. */
  function plan(found, previous = new Map()) {
    const book = new Map(previous);
    for (const s of found) if (s.type === 'name' && clean(s.value).length > 2) tagFor(s, book);
    const changes = found.map((s) => {
      const choices = choicesFor(s, book);
      const separate = tagFor(s, book);
      return { ...s, key: keyOf(s), use: true, tag: separate, separate, choices: choices.length > 1 ? choices : [] };
    });
    return { changes, book };
  }
  function replace(text, changes) {
    let pos = 0, out = '';
    for (const s of changes) {
      if (!s.use) continue;
      if (pos > s.start || text.slice(s.start, s.end) !== s.value) throw new Error('원문이 바뀌었습니다.');
      out += text.slice(pos, s.start) + s.tag;
      pos = s.end;
    }
    return out + text.slice(pos);
  }
  function record(kind, found = [], files = 0) {
    const types = {};
    for (const { type } of found) types[type] = (types[type] || 0) + 1;
    try { chrome.runtime.sendMessage({ type: 'stats', kind, types, files }).catch(() => {}); } catch { /* 갱신된 탭에서는 집계 생략 */ }
  }
  globalThis.PromptShieldReview = { defaults, policy, mayPass, plan, replace, record };
})();
