document.addEventListener("DOMContentLoaded", function () {
  // Show / hide password buttons
  document.querySelectorAll(".toggle-pw").forEach(function (button) {
    button.addEventListener("click", function () {
      var input = document.getElementById(button.dataset.target);
      if (!input) return;
      var showing = input.type === "text";
      input.type = showing ? "password" : "text";
      button.textContent = showing ? "Show" : "Hide";
    });
  });

  // Display selected file name and size
  var fileInput = document.getElementById("file");
  var fileInfo = document.getElementById("file-info");
  if (fileInput && fileInfo) {
    var defaultText = fileInfo.innerHTML;
    fileInput.addEventListener("change", function () {
      if (!fileInput.files || fileInput.files.length === 0) {
        fileInfo.innerHTML = defaultText;
        return;
      }
      var f = fileInput.files[0];
      fileInfo.textContent = "Selected: " + f.name + " (" + formatBytes(f.size) + ")";
    });
  }

  // Client-side password confirmation hint on Encrypt form
  var encryptForm = document.getElementById("encrypt-form");
  if (encryptForm) {
    var pw = document.getElementById("password");
    var confirmPw = document.getElementById("confirm_password");
    var mismatch = document.getElementById("pw-mismatch");

    function checkMatch() {
      if (!confirmPw.value) {
        mismatch.hidden = true;
        return true;
      }
      var matches = pw.value === confirmPw.value;
      mismatch.hidden = matches;
      return matches;
    }

    pw.addEventListener("input", checkMatch);
    confirmPw.addEventListener("input", checkMatch);

    encryptForm.addEventListener("submit", function (event) {
      if (!checkMatch()) {
        event.preventDefault();
        confirmPw.focus();
      }
    });
  }

  // Simple confirmation before clearing history log
  var clearForm = document.getElementById("clear-history-form");
  if (clearForm) {
    clearForm.addEventListener("submit", function (event) {
      if (!window.confirm("Clear all activity log entries? Saved files on disk will not be deleted.")) {
        event.preventDefault();
      }
    });
  }

  function formatBytes(bytes) {
    if (bytes < 1024) return bytes + " B";
    var units = ["KB", "MB", "GB"];
    var val = bytes;
    for (var i = 0; i < units.length; i++) {
      val = val / 1024;
      if (val < 1024 || i === units.length - 1) {
        return val.toFixed(1) + " " + units[i];
      }
    }
    return val.toFixed(1) + " GB";
  }
});
