document.addEventListener("DOMContentLoaded", function () {
  var textarea = document.querySelector('textarea[name="text_content"]');
  if (textarea) {
    var counter = document.createElement("small");
    counter.className = "text-muted d-block mt-1";
    textarea.parentNode.appendChild(counter);

    function updateCounter() {
      var maxLen = textarea.getAttribute("maxlength") || 25000;
      counter.textContent = textarea.value.length + " / " + maxLen + " characters";
    }
    textarea.addEventListener("input", updateCounter);
    updateCounter();
  }

  // Highlight active progress state when submitting Analyze forms
  document.querySelectorAll(".ps-analyze-form").forEach(function (form) {
    form.addEventListener("submit", function () {
      var btn = form.querySelector('button[type="submit"]');
      if (btn) {
        btn.disabled = true;
        btn.textContent = "Analyzing through hybrid pipeline...";
      }
      var steps = document.querySelectorAll(".ps-steps .ps-step");
      if (steps.length >= 3) {
        steps[0].classList.add("done");
        steps[1].classList.add("done");
        steps[2].classList.add("active");
      }
    });
  });
});

function getCsrfToken() {
  var meta = document.querySelector('meta[name="csrf-token"]');
  return meta ? meta.getAttribute("content") : "";
}
