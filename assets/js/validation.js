(function () {
    "use strict";

    function showFormError(form, message) {
        var box = form.querySelector(".js-form-error");
        if (box) {
            box.textContent = message;
            box.style.display = "block";
        } else {
            window.alert(message);
        }
    }

    function clearValidationState(form) {
        var box = form.querySelector(".js-form-error");
        if (box) {
            box.textContent = "";
            box.style.display = "none";
        }
        form.querySelectorAll(".cw-input-error").forEach(function (el) {
            el.classList.remove("cw-input-error");
        });
        form.querySelectorAll(".cw-field-error.js-dynamic-error").forEach(function (el) {
            el.remove();
        });
    }

    function markFieldError(field, message) {
        if (!field) {
            return;
        }
        field.classList.add("cw-input-error");
        var next = field.nextElementSibling;
        if (next && next.classList.contains("cw-field-error")) {
            next.textContent = message;
            return;
        }
        var span = document.createElement("span");
        span.className = "cw-field-error js-dynamic-error";
        span.textContent = message;
        field.insertAdjacentElement("afterend", span);
    }

    function scrollToFormTopOrField(firstInvalidField) {
        window.scrollTo({ top: 0, behavior: "smooth" });
        if (firstInvalidField && typeof firstInvalidField.scrollIntoView === "function") {
            firstInvalidField.scrollIntoView({ behavior: "smooth", block: "center" });
            if (typeof firstInvalidField.focus === "function") {
                firstInvalidField.focus({ preventScroll: true });
            }
        }
    }

    // Smoothly scroll to top if server-side validation returned errors
    var serverErr = document.querySelector(".js-server-error");
    if (serverErr) {
        window.scrollTo({ top: 0, behavior: "smooth" });
    }

    // Clear individual field highlight when user edits it
    document.querySelectorAll("form[data-validate] input, form[data-validate] select, form[data-validate] textarea").forEach(function (el) {
        var eventName = el.tagName === "SELECT" ? "change" : "input";
        el.addEventListener(eventName, function () {
            el.classList.remove("cw-input-error");
            var next = el.nextElementSibling;
            if (next && next.classList.contains("cw-field-error")) {
                next.remove();
            }
        });
    });

    // Live Risk Assessment Preview (Likelihood x Impact)
    function updateRiskPreview() {
        var lSelect = document.getElementById("likelihood");
        var iSelect = document.getElementById("impact");
        var scoreOut = document.getElementById("riskScoreOutput");
        var levelOut = document.getElementById("riskLevelOutput");

        if (!lSelect || !iSelect || !scoreOut || !levelOut) {
            return;
        }

        var l = parseInt(lSelect.value, 10);
        var i = parseInt(iSelect.value, 10);

        if (isNaN(l) || isNaN(i) || l < 1 || l > 5 || i < 1 || i > 5) {
            scoreOut.textContent = "--";
            levelOut.textContent = "Not selected";
            levelOut.className = "cw-badge badge-neutral";
            return;
        }

        var score = l * i;
        var level = "Low";
        var badge = "badge-low";

        if (score >= 17) {
            level = "Critical (Auto-Critical)";
            badge = "badge-critical";
        } else if (score >= 10) {
            level = "High";
            badge = "badge-high";
        } else if (score >= 5) {
            level = "Medium";
            badge = "badge-medium";
        }

        scoreOut.textContent = String(score);
        levelOut.textContent = level;
        levelOut.className = "cw-badge " + badge;
    }

    document.querySelectorAll("[data-risk-input]").forEach(function (el) {
        el.addEventListener("change", updateRiskPreview);
    });
    updateRiskPreview();

    // Form Validation Rules
    document.querySelectorAll("form[data-validate]").forEach(function (form) {
        form.addEventListener("submit", function (event) {
            clearValidationState(form);
            var mode = form.getAttribute("data-validate");
            var errors = [];
            var firstInvalid = null;

            function addError(field, msg) {
                errors.push(msg);
                markFieldError(field, msg);
                if (!firstInvalid && field) {
                    firstInvalid = field;
                }
            }

            if (mode === "login") {
                var user = (form.username.value || "").trim();
                var pass = form.password.value || "";
                if (!user) {
                    addError(form.username, "Username is required.");
                }
                if (!pass) {
                    addError(form.password, "Password is required.");
                }
            } else if (mode === "verify-otp") {
                var otp = (form.otp_code.value || "").replace(/\s+/g, "");
                if (!/^\d{6}$/.test(otp)) {
                    addError(form.otp_code, "Please enter a valid 6-digit numeric OTP code.");
                }
            } else if (mode === "profile-info") {
                var pFull = (form.full_name.value || "").trim();
                var pUser = (form.username.value || "").trim();
                var pEmail = (form.email.value || "").trim();

                if (!pFull) {
                    addError(form.full_name, "Full name is required.");
                } else if (pFull.length > 150) {
                    addError(form.full_name, "Full name must not exceed 150 characters.");
                }
                if (!pUser) {
                    addError(form.username, "Username is required.");
                } else if (!/^[a-zA-Z0-9_.-]{3,50}$/.test(pUser)) {
                    addError(form.username, "Username must be 3-50 characters (letters, numbers, dots, underscores, hyphens).");
                }
                if (!pEmail) {
                    addError(form.email, "Email address is required.");
                } else if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(pEmail)) {
                    addError(form.email, "Please enter a valid email address.");
                }
            } else if (mode === "change-password") {
                var curPass = form.current_password.value || "";
                var newPass = form.new_password.value || "";
                var confPass = form.confirm_password.value || "";

                if (!curPass) {
                    addError(form.current_password, "Current password is required.");
                }
                if (!newPass) {
                    addError(form.new_password, "New password is required.");
                } else if (newPass.length < 8 || !/[A-Za-z]/.test(newPass) || !/[0-9]/.test(newPass)) {
                    addError(form.new_password, "New password must be at least 8 characters and include letters and numbers.");
                }
                if (!confPass) {
                    addError(form.confirm_password, "Please confirm your new password.");
                } else if (newPass !== confPass) {
                    addError(form.confirm_password, "New password and confirmation do not match.");
                }
            } else if (mode === "create-user") {
                var fullName = (form.full_name.value || "").trim();
                var uname = (form.username.value || "").trim();
                var email = (form.email.value || "").trim();
                var pwd = form.password.value || "";
                var roleId = form.role_id.value;

                if (!fullName) {
                    addError(form.full_name, "Full name is required.");
                }
                if (!uname || !/^[a-zA-Z0-9_.-]{3,50}$/.test(uname)) {
                    addError(form.username, "Username must be 3-50 valid characters.");
                }
                if (!email || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
                    addError(form.email, "Valid email address is required.");
                }
                if (pwd.length < 12) {
                    addError(form.password, "Password must be at least 12 characters long.");
                }
                if (!roleId) {
                    addError(form.role_id, "Please select a user role.");
                }
            } else if (mode === "incident-submit") {
                var title = (form.title.value || "").trim();
                var cat = form.incident_type.value;
                var dept = form.department_id.value;
                var sys = (form.affected_system.value || "").trim();
                var dt = form.date_occurred.value;
                var desc = (form.description.value || "").trim();
                var lVal = parseInt(form.likelihood.value, 10);
                var iVal = parseInt(form.impact.value, 10);

                if (!title) {
                    addError(form.title, "Incident title is required.");
                } else if (title.length > 150) {
                    addError(form.title, "Incident title must not exceed 150 characters.");
                }
                if (!cat) {
                    addError(form.incident_type, "Please select an incident category.");
                }
                if (!dept) {
                    addError(form.department_id, "Please select the affected department.");
                }
                if (sys.length > 150) {
                    addError(form.affected_system, "Affected system must not exceed 150 characters.");
                }
                if (!dt) {
                    addError(form.date_occurred, "Date and time discovered is required.");
                }
                if (!desc) {
                    addError(form.description, "Incident description is required.");
                }
                if (isNaN(lVal) || lVal < 1 || lVal > 5) {
                    addError(form.likelihood, "Please select a Likelihood rating (1-5).");
                }
                if (isNaN(iVal) || iVal < 1 || iVal > 5) {
                    addError(form.impact, "Please select an Impact rating (1-5).");
                }
            } else if (mode === "update-risk") {
                var rl = parseInt(form.likelihood.value, 10);
                var ri = parseInt(form.impact.value, 10);
                if (isNaN(rl) || rl < 1 || rl > 5) {
                    addError(form.likelihood, "Please select a valid Likelihood value (1-5).");
                }
                if (isNaN(ri) || ri < 1 || ri > 5) {
                    addError(form.impact, "Please select a valid Impact value (1-5).");
                }
            } else if (mode === "update-status") {
                var st = form.status.value;
                var f = (form.findings.value || "").trim();
                var r = (form.response_actions.value || "").trim();
                var res = (form.resolution_details.value || "").trim();
                var n = (form.notes.value || "").trim();

                if (!st) {
                    addError(form.status, "Please select an incident status.");
                }
                if (!f && !r && !res && !n) {
                    addError(form.findings, "Please enter findings, response actions, resolution details, or notes.");
                }
                if ((st === "Recovery" || st === "Closed") && !res) {
                    addError(form.resolution_details, "Resolution details are required for Recovery or Closed.");
                }
            } else if (mode === "assign-incident") {
                if (!form.assigned_to.value) {
                    addError(form.assigned_to, "Please choose a Security Analyst or Incident Response Officer.");
                }
            } else if (mode === "reopen-incident") {
                if (!(form.reason.value || "").trim()) {
                    addError(form.reason, "Please provide a justification for reopening this closed incident.");
                }
            }

            if (errors.length > 0) {
                event.preventDefault();
                showFormError(form, "Please fix the highlighted required fields before submitting.");
                scrollToFormTopOrField(firstInvalid);
            }
        });
    });

    // Logout Confirmation Modal
    var logoutModal = document.getElementById("cwLogoutModal");
    var logoutCancel = document.getElementById("cwLogoutCancel");

    function openLogoutModal() {
        if (logoutModal) {
            logoutModal.classList.add("is-open");
            if (logoutCancel) {
                logoutCancel.focus();
            }
        }
    }

    function closeLogoutModal() {
        if (logoutModal) {
            logoutModal.classList.remove("is-open");
        }
    }

    document.querySelectorAll("[data-logout-trigger]").forEach(function (btn) {
        btn.addEventListener("click", function (e) {
            e.preventDefault();
            openLogoutModal();
        });
    });

    if (logoutCancel) {
        logoutCancel.addEventListener("click", closeLogoutModal);
    }

    if (logoutModal) {
        logoutModal.addEventListener("click", function (e) {
            if (e.target === logoutModal) {
                closeLogoutModal();
            }
        });
    }

    document.addEventListener("keydown", function (e) {
        if (e.key === "Escape" && logoutModal && logoutModal.classList.contains("is-open")) {
            closeLogoutModal();
        }
    });
})();
