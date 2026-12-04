(function () {
  var el = document.querySelector('[data-poll]');
  if (!el) return;
  var url = el.getAttribute('data-poll');
  var current = el.getAttribute('data-status');
  setInterval(function () {
    fetch(url, { cache: 'no-store' })
      .then(function (r) { return r.json(); })
      .then(function (j) { if (j.status !== current) location.reload(); })
      .catch(function () {});
  }, 3000);
})();

(function () {
  document.addEventListener('click', function (e) {
    var btn = e.target.closest('[data-copy-target]');
    if (!btn) return;
    var box = document.getElementById(btn.getAttribute('data-copy-target'));
    if (!box) return;
    var done = function () {
      var old = btn.textContent;
      btn.textContent = 'Copied';
      setTimeout(function () { btn.textContent = old; }, 1800);
    };
    if (navigator.clipboard && navigator.clipboard.writeText) {
      navigator.clipboard.writeText(box.value).then(done, function () { box.select(); });
    } else { box.select(); document.execCommand('copy'); done(); }
  });
})();
