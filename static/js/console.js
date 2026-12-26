// Maintenance console client. All output is inserted as text only.
(function () {
  var out = document.getElementById('out');
  var form = document.getElementById('cmdline');
  var input = document.getElementById('cmd');
  var promptEl = document.getElementById('prompt');
  var picker = document.getElementById('picker');
  var token = document.querySelector('meta[name="t"]').content;
  var history = [], hIndex = -1;

  function print(text) {
    if (text) out.textContent += text + '\n';
    out.scrollTop = out.scrollHeight;
  }
  function saveDownload(file) {
    var blob = new Blob([file.content], { type: 'text/csv' });
    var a = document.createElement('a');
    a.href = URL.createObjectURL(blob);
    a.download = file.filename;
    a.click();
    URL.revokeObjectURL(a.href);
  }
  function post(path, body, isForm) {
    var opts = { method: 'POST', headers: { 'X-CSRF-Token': token } };
    if (isForm) { opts.body = body; }
    else {
      opts.headers['Content-Type'] = 'application/json';
      opts.body = JSON.stringify(body);
    }
    return fetch(path, opts).then(function (r) { return r.json(); });
  }
  function handle(data) {
    if (data.clear) out.textContent = '';
    print(data.output);
    if (data.prompt) promptEl.textContent = data.prompt;
    if (data.download) saveDownload(data.download);
    if (data.upload) picker.click();
  }

  form.addEventListener('submit', function (e) {
    e.preventDefault();
    var cmd = input.value.trim();
    print(promptEl.textContent + cmd);
    input.value = '';
    if (cmd) { history.push(cmd); hIndex = history.length; }
    post('/cmd', { command: cmd }).then(handle).catch(function () {
      print('Connection error. Please retry.');
    });
  });
  input.addEventListener('keydown', function (e) {
    if (e.key === 'ArrowUp' && hIndex > 0) {
      hIndex--; input.value = history[hIndex]; e.preventDefault();
    } else if (e.key === 'ArrowDown' && hIndex < history.length - 1) {
      hIndex++; input.value = history[hIndex]; e.preventDefault();
    }
  });
  picker.addEventListener('change', function () {
    if (!picker.files.length) return;
    var fd = new FormData();
    fd.append('file', picker.files[0]);
    post('/upload', fd, true).then(handle).catch(function () {
      print('Upload failed.');
    });
    picker.value = '';
  });
  document.addEventListener('click', function () { input.focus(); });
})();
