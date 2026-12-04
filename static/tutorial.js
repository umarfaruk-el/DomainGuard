// The welcome-page walkthrough. Plays on its own when the page opens (step by step, on request,
// for visitors who prefer reduced motion). Four scenes driven by timers.
(function () {
  var root = document.getElementById('tutorial');
  if (!root) return;
  var stage = root.querySelector('.tutorial-stage');
  var scenes = [].slice.call(root.querySelectorAll('.scene'));
  var dots = [].slice.call(root.querySelectorAll('.t-dot'));
  var caps = [].slice.call(root.querySelectorAll('[data-caption]'));
  var playBtn = root.querySelector('[data-action="play"]');
  var playLabel = root.querySelector('.play-label');
  var toggleBtn = root.querySelector('[data-action="toggle"]');
  var reduce = !!(window.matchMedia && window.matchMedia('(prefers-reduced-motion: reduce)').matches);
  var DOMAIN = 'yourcompany.com';
  var LAST = scenes.length - 1;
  var timers = [];
  var step = 0;
  var state = 'idle'; // idle | playing | paused | manual | done

  function later(fn, ms) { timers.push(setTimeout(fn, ms)); }
  function clearTimers() { timers.forEach(clearTimeout); timers = []; }

  function type(el, text, start) {
    for (var k = 1; k <= text.length; k++) {
      (function (n) { later(function () { el.textContent = text.slice(0, n); }, start + n * 65); })(k);
    }
  }

  function moveCursor(cursor, target) {
    if (!cursor || !target) return;
    var s = stage.getBoundingClientRect(), t = target.getBoundingClientRect();
    var x = t.left - s.left + t.width * 0.6, y = t.top - s.top + t.height * 0.55;
    cursor.style.transition = 'none';
    cursor.style.transform = 'translate(' + (s.width * 0.8) + 'px,' + (s.height * 0.95) + 'px)';
    cursor.style.opacity = '1';
    void cursor.offsetWidth;
    cursor.style.transition = 'transform .9s cubic-bezier(.2,.7,.2,1)';
    cursor.style.transform = 'translate(' + x + 'px,' + y + 'px)';
  }

  function resetScene(s) {
    s.classList.remove('confirmed');
    [].forEach.call(s.querySelectorAll('.pressed'), function (e) { e.classList.remove('pressed'); });
    var cur = s.querySelector('.cursor');
    if (cur) { cur.style.transition = 'none'; cur.style.opacity = '0'; }
    var typed = s.querySelector('.typed');
    if (typed) typed.textContent = '';
  }

  function mock(s, name) { return s.querySelector('[data-mock="' + name + '"]'); }

  // click the mock button: cursor arrives, button presses, then (optionally) the chip flips to "done"
  function clickThrough(i, name, moveAt, pressAt, confirmAt) {
    var s = scenes[i];
    later(function () { moveCursor(s.querySelector('.cursor'), mock(s, name)); }, moveAt);
    later(function () { mock(s, name).classList.add('pressed'); }, pressAt);
    if (confirmAt) later(function () { s.classList.add('confirmed'); }, confirmAt);
  }

  function runScene(i) {
    if (i === 0) {
      type(scenes[0].querySelector('.typed'), DOMAIN, 450);
      clickThrough(0, 'check', 1700, 2650);
      later(next, 3500);
    } else if (i === 1) {
      clickThrough(1, 'verify', 1500, 2450, 2900);
      later(next, 4300);
    } else if (i === 2) {
      clickThrough(2, 'pay', 1300, 2250, 2700);
      later(next, 4000);
    } else {
      later(finish, 4200);
    }
  }

  function showStatic(i) {
    var s = scenes[i], typed = s.querySelector('.typed');
    if (typed) typed.textContent = DOMAIN;
    if (i === 1 || i === 2) s.classList.add('confirmed');
    toggleBtn.textContent = i === LAST ? 'Start over' : 'Next step';
  }

  function show(i) {
    clearTimers();
    step = i;
    scenes.forEach(function (s, k) { if (k !== i) { s.classList.remove('is-active'); resetScene(s); } });
    resetScene(scenes[i]);
    scenes[i].classList.remove('is-active');
    void scenes[i].offsetWidth; // restart this scene's animations
    scenes[i].classList.add('is-active');
    dots.forEach(function (d, k) {
      if (k === i) d.setAttribute('aria-current', 'step'); else d.removeAttribute('aria-current');
    });
    caps.forEach(function (c, k) { c.hidden = k !== i; });
    if (reduce) showStatic(i); else runScene(i);
  }

  function next() { if (state === 'playing') show(step + 1); }

  function finish() {
    clearTimers();
    state = 'done';
    root.classList.remove('is-playing');
    root.classList.add('is-done');
    playLabel.textContent = 'Replay';
    toggleBtn.hidden = true;
  }

  function begin(from) {
    state = reduce ? 'manual' : 'playing';
    root.classList.add('is-playing');
    root.classList.remove('is-done', 'is-paused');
    toggleBtn.hidden = false;
    toggleBtn.textContent = reduce ? 'Next step' : 'Pause';
    show(from);
  }

  playBtn.addEventListener('click', function () { begin(0); });

  toggleBtn.addEventListener('click', function () {
    if (state === 'manual') { show(step === LAST ? 0 : step + 1); return; }
    if (state === 'playing') {
      state = 'paused'; clearTimers();
      root.classList.add('is-paused'); toggleBtn.textContent = 'Resume';
    } else if (state === 'paused') {
      state = 'playing'; root.classList.remove('is-paused'); toggleBtn.textContent = 'Pause'; show(step);
    }
  });

  dots.forEach(function (d) {
    d.addEventListener('click', function () {
      var i = parseInt(d.getAttribute('data-go'), 10);
      if (state === 'idle' || state === 'done') { begin(i); return; }
      if (state === 'paused') { state = 'playing'; root.classList.remove('is-paused'); toggleBtn.textContent = 'Pause'; }
      show(i);
    });
  });

  begin(0); // the first thing a visitor sees is the walkthrough playing
})();
