// The admin page's browser code. ./admin-page serves both functions as source text, so each must be
// self-contained: no imports and no references to anything else in this module.

interface FormPart {
  textContent: string | null;
  dataset: Record<string, string | undefined>;
  setAttribute(name: string, value: string): void;
  removeAttribute(name: string): void;
}

interface GuardedForm {
  getAttribute(name: string): string | null;
  setAttribute(name: string, value: string): void;
  removeAttribute(name: string): void;
  querySelector(selector: string): FormPart | null;
}

/**
 * Run a form's request unless one is already running. The submit button shows its `data-busy` label
 * meanwhile, and a failure is written to the form's own alert.
 */
export async function submitOnce(form: GuardedForm, send: () => Promise<void>): Promise<void> {
  if (form.getAttribute("aria-busy") === "true") return;
  const button = form.querySelector('button[type="submit"]');
  const alert = form.querySelector('[role="alert"]');
  if (!button || !alert) return;
  const label = button.textContent;
  form.setAttribute("aria-busy", "true");
  // Not `disabled`, which would drop keyboard focus.
  button.setAttribute("aria-disabled", "true");
  button.textContent = button.dataset.busy ?? label;
  alert.textContent = "";
  try {
    await send();
  } catch (error) {
    alert.textContent = error instanceof Error ? error.message : String(error);
  } finally {
    button.textContent = label;
    button.removeAttribute("aria-disabled");
    form.removeAttribute("aria-busy");
  }
}

// The Worker's types have no DOM, so this names the parts of it the page uses.
interface PageEvent {
  target: PageElement;
  preventDefault(): void;
}

interface PageNode {
  querySelector(selector: string): PageElement | null;
  addEventListener(type: string, listener: (event: PageEvent) => void): void;
}

interface PageElement extends GuardedForm, PageNode {
  textContent: string | null;
  value: string;
  dataset: Record<string, string | undefined>;
  childNodes: Iterable<PageElement>;
  content: { cloneNode(deep: boolean): PageNode };
  querySelector(selector: string): PageElement | null;
  closest(selector: string): PageElement | null;
  replaceChildren(...nodes: PageElement[]): void;
  prepend(node: PageNode): void;
  remove(): void;
  focus(): void;
  reset(): void;
  showModal(): void;
  close(): void;
}

interface BrowserPage {
  document: PageNode;
  location: { pathname: string; search: string };
  history: { replaceState(data: unknown, unused: string, url: string): void };
  navigator: { clipboard: { writeText(value: string): Promise<void> } };
  DOMParser: new () => { parseFromString(text: string, type: string): PageNode };
  FormData: new (form: PageElement) => Iterable<[string, string]>;
  fetch(
    path: string,
    options: { method?: string; body?: string; headers: Record<string, string> },
  ): Promise<{ ok: boolean; status: number; text(): Promise<string> }>;
  addEventListener(type: string, listener: (event: PageEvent) => void): void;
}

/** Wire up the admin page. */
export function adminClient(guard: typeof submitOnce): void {
  const page = globalThis as unknown as BrowserPage;
  const find = (selector: string, root: PageNode = page.document): PageElement => {
    const element = root.querySelector(selector);
    if (!element) throw new Error(`The page has no ${selector}`);
    return element;
  };
  const registry = find("#registry");
  const filterForm = find("#filter");
  const refreshForm = find("#refresh");
  const customerForm = find("#customer");
  const issueDialog = find("#issue-dialog");
  const issueForm = find("#issue");
  const revokeDialog = find("#revoke-dialog");
  const revokeForm = find("#revoke");
  const credentials = find("#new-credentials");
  const notice = find("#notice");

  const request = async (path: string, body?: unknown): Promise<string> => {
    const reply = await page
      .fetch(path, {
        headers: { "content-type": "application/json" },
        ...(body === undefined ? {} : { method: "POST", body: JSON.stringify(body) }),
      })
      .catch(() => {
        throw new Error(
          "No answer from the service. Refresh the records to see whether the change was made before you try again. If this continues, sign in again in another tab.",
        );
      });
    const text = await reply.text();
    if (!reply.ok) throw new Error(text || `The request failed with status ${reply.status}.`);
    return text;
  };

  // Only the newest refresh may write, so a slow earlier answer cannot restore old records.
  let newestRefresh = 0;
  // The filters and pages on show. Every refresh asks for the same ones, and the address names them.
  let view = `${page.location.pathname}${page.location.search}`;
  let pendingAction: "filter" | "clear" | "refresh" = "refresh";
  const statusMessage = (
    action: "filter" | "clear" | "refresh",
    records: PageElement,
  ): string => {
    const prefix =
      action === "clear"
        ? "Filters cleared."
        : action === "filter"
          ? "Filters applied."
          : "Records refreshed.";
    const counts = records.dataset;
    if (
      counts.customers === undefined ||
      counts.credentials === undefined ||
      counts.audits === undefined
    ) {
      return prefix;
    }
    const tables = [
      {
        label: "Customers",
        count: Number(counts.customers),
        more: counts.customersMore === "true",
        filtered: counts.customersFiltered === "true",
      },
      {
        label: "Credentials",
        count: Number(counts.credentials),
        more: counts.credentialsMore === "true",
        filtered: counts.credentialsFiltered === "true",
      },
      {
        label: "Signing audits",
        count: Number(counts.audits),
        more: counts.auditsMore === "true",
        filtered: counts.auditsFiltered === "true",
      },
    ];
    const anyFiltered = tables.some((table) => table.filtered);
    if (anyFiltered && tables.every((table) => table.filtered && table.count === 0)) {
      return `${prefix} No matching records in loaded rows.`;
    }
    const parts = tables.map((table) => {
      if (table.filtered) {
        if (table.count === 0) return `${table.label}: no matches`;
        const matchWord = table.count === 1 ? "match" : "matches";
        return `${table.label}: ${table.count} ${matchWord}${table.more ? " (more available)" : ""}`;
      }
      if (anyFiltered) {
        return `${table.label}: ${table.count} shown, not filtered${table.more ? " (more available)" : ""}`;
      }
      return `${table.label}: ${table.count} shown${table.more ? " (more available)" : ""}`;
    });
    return `${prefix} Loaded rows: ${parts.join("; ")}.`;
  };
  const refresh = async (): Promise<PageElement | null> => {
    newestRefresh += 1;
    const current = newestRefresh;
    const asked = view;
    const parsed = new page.DOMParser().parseFromString(await request(asked), "text/html");
    const records = parsed.querySelector("#registry");
    if (!records) throw new Error("The records could not be read. Try again.");
    if (current !== newestRefresh) return null;
    // Clear filters can change the view while the form is busy, which skips its own request.
    if (asked !== view) return refresh();
    registry.replaceChildren(...records.childNodes);
    page.history.replaceState(null, "", view);
    return records;
  };
  // Saving a customer clears the filters outside the filter form, until its refresh ends.
  let clearing = false;
  // The pager buttons on show carry the old filters, so they wait while new ones are applied.
  const applyingFilters = (): boolean =>
    clearing || filterForm.getAttribute("aria-busy") === "true";
  const clearFilters = (): void => {
    for (const field of ["#q", "#customer_status", "#credential_status"]) find(field).value = "";
    view = "/admin";
  };
  // The change itself worked, so a failed refresh is reported beside the records, not on the form.
  const refreshAfterChange = async (): Promise<void> => {
    const alert = find('[role="alert"]', refreshForm);
    alert.textContent = "";
    try {
      await refresh();
    } catch {
      alert.textContent =
        "The change was saved, but the records below are out of date. Refresh them.";
    }
  };

  const showCredential = (customer: string, secret: string): void => {
    const card = find("#credential-card").content.cloneNode(true);
    const article = find("article", card);
    const heading = find("h3", card);
    const status = find('[role="status"]', card);
    heading.textContent = `Credential for ${customer}`;
    find("code", card).textContent = secret;
    find('[data-action="copy"]', card).addEventListener("click", async () => {
      try {
        await page.navigator.clipboard.writeText(secret);
        status.textContent = "Copied.";
      } catch {
        status.textContent = "Copying failed. Select the credential and copy it yourself.";
      }
    });
    find('[data-action="dismiss"]', card).addEventListener("click", () => {
      article.remove();
      find("#registry-heading").focus();
    });
    credentials.prepend(card);
    heading.focus();
  };

  const openDialog = (dialog: PageElement, form: PageElement, row: PageElement): void => {
    if (form.getAttribute("aria-busy") === "true") return;
    form.reset();
    find('[role="alert"]', form).textContent = "";
    find("[data-name]", form).textContent = row.dataset.name ?? "";
    form.dataset.path = row.dataset.path ?? "";
    form.dataset.target = row.dataset.name ?? "";
    dialog.showModal();
  };

  refreshForm.addEventListener("submit", (event) => {
    event.preventDefault();
    void guard(refreshForm, async () => {
      notice.textContent = "";
      pendingAction = "refresh";
      const committed = await refresh();
      if (committed) notice.textContent = statusMessage(pendingAction, committed);
    });
  });

  filterForm.addEventListener("submit", (event) => {
    event.preventDefault();
    void guard(filterForm, async () => {
      notice.textContent = "";
      pendingAction = "filter";
      const chosen = [...new page.FormData(filterForm)].filter(([, value]) => value !== "");
      const query = new URLSearchParams(Object.fromEntries(chosen)).toString();
      view = query ? `/admin?${query}` : "/admin";
      const committed = await refresh();
      if (committed) notice.textContent = statusMessage(pendingAction, committed);
    });
  });
  // A link, so that it works without scripts; followed here it would drop a shown credential.
  find('[data-action="clear"]', filterForm).addEventListener("click", (event) => {
    event.preventDefault();
    clearFilters();
    pendingAction = "clear";
    void guard(filterForm, async () => {
      notice.textContent = "";
      const committed = await refresh();
      if (committed) notice.textContent = statusMessage(pendingAction, committed);
    });
  });

  customerForm.addEventListener("submit", (event) => {
    event.preventDefault();
    void guard(customerForm, async () => {
      notice.textContent = "";
      await request("/admin/api/customers", Object.fromEntries(new page.FormData(customerForm)));
      customerForm.reset();
      // A new customer is on the newest page, and a filter could hide it.
      clearFilters();
      notice.textContent = "Customer saved.";
      clearing = true;
      void refreshAfterChange().finally(() => {
        clearing = false;
      });
    });
  });

  registry.addEventListener("click", (event) => {
    const button = event.target.closest("button[data-action]");
    if (button?.dataset.action === "page" && !applyingFilters()) {
      const path = button.dataset.path ?? "/admin";
      const heading = `#${button.dataset.table}-title`;
      void guard(refreshForm, async () => {
        view = path;
        await refresh();
        find(heading).focus();
      });
    }
    if (button?.dataset.action === "issue") openDialog(issueDialog, issueForm, button);
    if (button?.dataset.action === "revoke") {
      find("#revoke-effect").textContent = button.dataset.effect ?? "";
      openDialog(revokeDialog, revokeForm, button);
    }
  });

  issueForm.addEventListener("submit", (event) => {
    event.preventDefault();
    void guard(issueForm, async () => {
      const options: Record<string, number> = {};
      for (const [name, value] of new page.FormData(issueForm))
        if (value !== "") options[name] = Number(value);
      const issued = JSON.parse(await request(issueForm.dataset.path ?? "", options)) as {
        credential: string;
      };
      issueDialog.close();
      showCredential(issueForm.dataset.target ?? "", issued.credential);
      void refreshAfterChange();
    });
  });

  // The page has no backup form when no bucket is bound.
  const backupForm = page.document.querySelector("#backup");
  backupForm?.addEventListener("submit", (event) => {
    event.preventDefault();
    void guard(backupForm, async () => {
      const status = find('[role="status"]', backupForm);
      status.textContent = "";
      const { key } = JSON.parse(await request("/admin/api/backup", {})) as { key: string };
      status.textContent = `Backup written to ${key}. It replaces an earlier one from the same day.`;
    });
  });

  revokeForm.addEventListener("submit", (event) => {
    event.preventDefault();
    void guard(revokeForm, async () => {
      notice.textContent = "";
      await request(revokeForm.dataset.path ?? "", {});
      revokeDialog.close();
      notice.textContent = `Revoked: ${revokeForm.dataset.target ?? ""}.`;
      find("#registry-heading").focus();
      void refreshAfterChange();
    });
  });

  for (const [dialog, form] of [
    [issueDialog, issueForm],
    [revokeDialog, revokeForm],
  ] as const) {
    find('[data-action="cancel"]', form).addEventListener("click", () => {
      if (form.getAttribute("aria-busy") !== "true") dialog.close();
    });
    // Escape must not hide a request that is still running.
    dialog.addEventListener("cancel", (event) => {
      if (form.getAttribute("aria-busy") === "true") event.preventDefault();
    });
  }

  page.addEventListener("beforeunload", (event) => {
    if (credentials.querySelector("article")) event.preventDefault();
  });
}
