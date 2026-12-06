/* FlawX dashboard Alpine.js CSP components (ADR-023, FX-084).
 * Uses only Alpine.data(...) registrations; no eval or inline handlers.
 */
(() => {
  const THEME_KEY = "flawx-theme";
  const WIZARD_KEY = "flawx-wizard-dismissed";

  const applyTheme = (mode) => {
    const root = document.documentElement;
    if (mode === "dark" || mode === "light") {
      root.setAttribute("data-theme", mode);
    } else {
      root.removeAttribute("data-theme");
    }
  };

  try {
    const saved = localStorage.getItem(THEME_KEY);
    if (saved === "dark" || saved === "light") {
      applyTheme(saved);
    }
  } catch {
    /* ignore storage unavailability */
  }

  document.addEventListener("alpine:init", () => {
    const Alpine = window.Alpine;
    if (!Alpine) return;

    Alpine.data("themeToggle", () => ({
      theme: "system",
      init() {
        try {
          const saved = localStorage.getItem(THEME_KEY) || "";
          this.theme = saved === "dark" || saved === "light" ? saved : "system";
        } catch {
          this.theme = "system";
        }
        applyTheme(this.theme);
      },
      is(mode) {
        return this.theme === mode;
      },
      set(mode) {
        this.theme = mode === "dark" || mode === "light" ? mode : "system";
        applyTheme(this.theme);
        try {
          if (this.theme === "system") {
            localStorage.removeItem(THEME_KEY);
          } else {
            localStorage.setItem(THEME_KEY, this.theme);
          }
        } catch {
          /* ignore storage unavailability */
        }
      },
    }));

    Alpine.data("navDrawer", () => ({
      open: false,
      toggle() {
        this.open = !this.open;
      },
      close() {
        this.open = false;
      },
    }));

    Alpine.data("tabs", (initial = "") => ({
      active: initial,
      init() {
        if (!this.active && this.$el && this.$el.dataset.defaultTab) {
          this.active = this.$el.dataset.defaultTab;
        }
      },
      select(name) {
        this.active = name;
      },
      is(name) {
        return this.active === name;
      },
    }));

    Alpine.data("modal", () => ({
      open: false,
      show() {
        this.open = true;
      },
      hide() {
        this.open = false;
      },
    }));

    Alpine.data("scanForm", () => ({
      urlText: "",
      init() {
        if (this.$el && this.$el.dataset.initialUrls) {
          this.urlText = this.$el.dataset.initialUrls;
        }
      },
      hasUrl() {
        return this.urlText.trim().length > 0;
      },
    }));

    Alpine.data("copy", (initialText = "") => ({
      copied: false,
      _timer: null,
      label() {
        if (this.copied) return "Copied";
        return (this.$el && this.$el.dataset.label) || "Copy";
      },
      async run() {
        const el = this.$el;
        let text = initialText || (el && el.dataset.copy) || "";
        if (!text && el && el.dataset.copyTarget) {
          const target = document.getElementById(el.dataset.copyTarget);
          text = target ? target.textContent || target.value || "" : "";
        }
        if (!text) return;
        try {
          if (navigator.clipboard && navigator.clipboard.writeText) {
            await navigator.clipboard.writeText(text);
          } else {
            const ta = document.createElement("textarea");
            ta.value = text;
            ta.setAttribute("readonly", "");
            ta.className = "sr-only";
            document.body.appendChild(ta);
            ta.select();
            document.execCommand("copy");
            ta.remove();
          }
          this.copied = true;
          if (this._timer) clearTimeout(this._timer);
          this._timer = setTimeout(() => {
            this.copied = false;
          }, 2000);
        } catch {
          this.copied = false;
        }
      },
    }));

    Alpine.data("wizard", () => ({
      dismissed: false,
      forced: false,
      init() {
        this.forced = Boolean(this.$el && this.$el.dataset.force === "1");
        try {
          this.dismissed = localStorage.getItem(WIZARD_KEY) === "1";
        } catch {
          this.dismissed = false;
        }
      },
      visible() {
        return this.forced || !this.dismissed;
      },
      wasDismissed() {
        return this.dismissed;
      },
      dismiss() {
        this.dismissed = true;
        this.forced = false;
        try {
          localStorage.setItem(WIZARD_KEY, "1");
        } catch {
          /* ignore */
        }
      },
      restore() {
        this.dismissed = false;
        try {
          localStorage.removeItem(WIZARD_KEY);
        } catch {
          /* ignore */
        }
      },
    }));
  });
})();
