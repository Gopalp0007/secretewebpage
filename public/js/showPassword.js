// Adds simple "show password" toggle to buttons with data-toggle="show-password"
document.addEventListener("click", function (e) {
  const btn = e.target.closest("[data-toggle='show-password']");
  if (!btn) return;
  const targetSelector = btn.getAttribute("data-target");
  const input = document.querySelector(targetSelector);
  if (!input) return;
  if (input.type === "password") {
    input.type = "text";
    btn.textContent = "Hide";
  } else {
    input.type = "password";
    btn.textContent = "Show";
  }
});
