// Admin dashboard: live polling, scenario/reset, leak check, replay.
// All dynamic text is inserted with textContent (no innerHTML of user data,
// except the server-rendered fragment which Jinja autoescapes).
(function () {
  var STR = window.CG_STRINGS || {};
  var csrf = document.querySelector('meta[name="csrf"]').content;

  var themeBtn = document.getElementById('themeToggle');
  var themeLabel = document.getElementById('themeLabel');
  function paintTheme() {
    themeLabel.textContent =
      document.documentElement.dataset.theme === 'dark' ? STR.light : STR.dark;
  }
  paintTheme();
  themeBtn.addEventListener('click', function () {
    var next = document.documentElement.dataset.theme === 'dark' ? 'light' : 'dark';
    document.documentElement.dataset.theme = next;
    localStorage.setItem('cg_theme', next);
    paintTheme();
  });
  document.getElementById('langToggle').addEventListener('click', function () {
    var next = window.CG_LANG === 'ar' ? 'en' : 'ar';
    document.cookie = 'adm_lang=' + next + ';path=/;max-age=31536000';
    location.reload();
  });

  function post(path, body, isForm) {
    var opts = { method: 'POST', headers: { 'X-CSRF-Token': csrf } };
    if (isForm) { opts.body = body; }
    else if (body) {
      opts.headers['Content-Type'] = 'application/json';
      opts.body = JSON.stringify(body);
    }
    return fetch(path, opts).then(function (r) { return r.json(); });
  }
  function notice(el, title, body) {
    el.textContent = '';
    var div = document.createElement('div');
    div.className = 'notice';
    var strong = document.createElement('strong');
    strong.textContent = title;
    div.appendChild(strong);
    if (body) div.appendChild(document.createTextNode(' — ' + body));
    el.appendChild(div);
  }
  function showLeak(el, data) {
    el.textContent = '';
    var div = document.createElement('div');
    if (data.verdict === 'identified') {
      div.className = 'notice';
      var strong = document.createElement('strong');
      strong.textContent = STR.identified;
      div.appendChild(strong);
      var ul = document.createElement('ul');
      data.sources.forEach(function (s) {
        var li = document.createElement('li');
        li.textContent = STR.session + ' ' + s.label + ' — ' +
          s.matched_rows + ' ' + STR.rows + ' (' + s.match_pct + '% ' +
          STR.match + ')';
        ul.appendChild(li);
      });
      div.appendChild(ul);
    } else {
      div.className = 'error';
      var b = document.createElement('strong');
      b.textContent = STR.insufficient;
      div.appendChild(b);
    }
    el.appendChild(div);
  }

  var result = document.getElementById('actionResult');
  document.getElementById('scenarioBtn').addEventListener('click', function () {
    post('/admin/scenario').then(function (data) {
      notice(result, STR.done, STR.summary +
        ' (A=' + data.session_a + ', B=' + data.session_b + ')');
      setTimeout(function () {
        location.href = '/admin?session=' + data.b_id;
      }, 1200);
    });
  });
  document.getElementById('resetBtn').addEventListener('click', function () {
    post('/admin/reset').then(function () {
      notice(result, STR.resetDone);
      setTimeout(function () { location.href = '/admin'; }, 800);
    });
  });

  document.getElementById('leakForm').addEventListener('submit', function (e) {
    e.preventDefault();
    var file = document.getElementById('leakFile').files[0];
    if (!file) return;
    var fd = new FormData();
    fd.append('file', file);
    post('/admin/leak-check', fd, true).then(function (data) {
      showLeak(document.getElementById('leakResult'), data);
    });
  });

  var breakText = document.getElementById('breakText');
  var originalCopy = breakText.value;
  document.querySelectorAll('[data-break]').forEach(function (btn) {
    btn.addEventListener('click', function () {
      var all = breakText.value.trim().split('\n');
      var head = all[0], rows = all.slice(1), mode = btn.dataset.break;
      if (mode === 'reset') { breakText.value = originalCopy; return; }
      if (mode === 'half') rows = rows.filter(function (_, i) { return i % 2 === 0; });
      if (mode === 'five') rows = rows.slice(0, 5);
      if (mode === 'shuffle') rows.reverse();
      if (mode === 'round') rows = rows.map(function (r) {
        var parts = r.split(',');
        var last = parseFloat(parts[parts.length - 1]);
        if (!isNaN(last)) parts[parts.length - 1] = String(Math.round(last / 100) * 100);
        return parts.join(',');
      });
      breakText.value = [head].concat(rows).join('\n');
    });
  });
  document.getElementById('breakCheck').addEventListener('click', function () {
    var fd = new FormData();
    fd.append('csv_text', breakText.value);
    post('/admin/leak-check', fd, true).then(function (data) {
      showLeak(document.getElementById('breakResult'), data);
    });
  });

  // Live polling of the server-rendered fragment + delegated buttons.
  var live = document.getElementById('live');
  function refresh() {
    var params = new URLSearchParams(location.search);
    var session = params.get('session');
    fetch('/admin/fragment' + (session ? '?session=' + session : ''))
      .then(function (r) { return r.text(); })
      .then(function (html) { live.innerHTML = html; })
      .catch(function () { /* keep last good render */ });
  }
  setInterval(refresh, 3000);

  live.addEventListener('click', function (e) {
    var twinBtn = e.target.closest('[data-twin-policies]');
    if (twinBtn) {
      post('/admin/twin/' + twinBtn.dataset.twinPolicies +
           '/policies').then(refresh);
      return;
    }
    var policyBtn = e.target.closest('[data-policy]');
    if (policyBtn) {
      post('/admin/policy/' + policyBtn.dataset.policy + '/' +
           policyBtn.dataset.action).then(refresh);
      return;
    }
    if (e.target.id === 'replayBtn') {
      var items = live.querySelectorAll('#timelineList li');
      items.forEach(function (li) {
        li.classList.remove('current'); li.style.opacity = '.35';
      });
      items.forEach(function (li, i) {
        setTimeout(function () {
          items.forEach(function (x) { x.classList.remove('current'); });
          li.classList.add('current'); li.style.opacity = '1';
          li.scrollIntoView({ block: 'nearest', behavior: 'smooth' });
        }, i * 650);
      });
    }
  });
})();
