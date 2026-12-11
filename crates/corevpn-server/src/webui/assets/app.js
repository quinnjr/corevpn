// The web UI's script, served by the web UI itself: its pages run no inline
// script (the Content-Security-Policy allows none).
document.addEventListener("DOMContentLoaded", function () {
  // (a form asking first, e.g. revoke: data-confirm holds the question)
  document.querySelectorAll("form[data-confirm]").forEach(function (form) {
    form.addEventListener("submit", function (event) {
      if (!window.confirm(form.getAttribute("data-confirm"))) {
        event.preventDefault();
      }
    });
  });
  // (a new client's config page: its file downloaded once the page shows)
  var download = document.querySelector("a[data-auto-download]");
  if (download) {
    setTimeout(function () {
      download.click();
    }, 500);
  }
});
