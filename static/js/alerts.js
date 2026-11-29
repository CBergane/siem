(function () {
  'use strict';
  document.addEventListener('submit', function (event) {
    var form = event.target;
    if (!form.matches('[data-alert-mutation]')) return;
    if (form.getAttribute('aria-busy') === 'true') {
      event.preventDefault();
      return;
    }
    form.setAttribute('aria-busy', 'true');
    form.querySelectorAll('button[type="submit"]:not(:disabled)').forEach(function (button) {
      button.disabled = true;
      button.setAttribute('data-alert-disabled', '');
    });
  });
  window.addEventListener('pageshow', function () {
    document.querySelectorAll('[data-alert-mutation][aria-busy]').forEach(function (form) {
      form.removeAttribute('aria-busy');
      form.querySelectorAll('[data-alert-disabled]').forEach(function (button) {
        button.disabled = false;
        button.removeAttribute('data-alert-disabled');
      });
    });
  });
})();
