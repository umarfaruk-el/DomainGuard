// Marks the page as script-enabled before first paint, so scroll animations can start hidden without a flash.
// If the main UI script doesn't run within 2.5 seconds, everything is simply shown.
document.documentElement.classList.add('js');
setTimeout(function () {
  if (!window.__uiReady) document.documentElement.classList.remove('js');
}, 2500);
