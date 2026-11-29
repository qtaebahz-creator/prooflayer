from __future__ import annotations

"""Small same-origin browser sign-in page for the local foundation service."""

import base64
import hashlib

from .auth_http import AuthHTTPResponse


_STYLE = """
* { box-sizing: border-box; }
body { margin: 0; padding: 2rem 1rem; background: #f3f6fb; color: #17212b; font-family: Arial, sans-serif; }
main { max-width: 58rem; margin: 5vh auto; }
[hidden] { display: none !important; }
h1, h2, p { margin-top: 0; }
#login-panel { max-width: 30rem; margin: 8vh auto; padding: 2rem; background: white; border: 1px solid #d9e0e7; border-radius: .75rem; box-shadow: 0 10px 30px #17212b0d; }
#login-panel h1 { margin-bottom: .4rem; }
.muted { color: #5c6875; }
form { display: grid; gap: .8rem; margin-top: 1.4rem; }
label { display: grid; gap: .35rem; }
input { width: 100%; padding: .7rem; border: 1px solid #9ba8b5; border-radius: .35rem; font: inherit; }
button { padding: .7rem 1rem; border: 0; border-radius: .35rem; background: #174ea6; color: white; font: inherit; cursor: pointer; }
button:disabled { opacity: .65; cursor: wait; }
#status { min-height: 1.5rem; margin: .8rem 0; }
#status[data-kind="error"] { color: #a12622; }
.topbar { display: flex; align-items: center; justify-content: space-between; gap: 1rem; margin-bottom: 1.5rem; padding: 1.2rem 1.5rem; background: white; border: 1px solid #d9e0e7; border-radius: .75rem; }
.topbar h1 { margin: 0 0 .25rem; font-size: 1.5rem; }
.topbar p { margin: 0; }
.eyebrow { color: #174ea6; font-size: .78rem; font-weight: 700; letter-spacing: .06em; }
.dashboard-grid { display: grid; grid-template-columns: repeat(3, minmax(0, 1fr)); gap: 1rem; }
.card { min-width: 0; padding: 1.25rem; background: white; border: 1px solid #d9e0e7; border-radius: .75rem; }
.card h2 { margin-bottom: .9rem; font-size: 1.05rem; }
.card p { margin-bottom: .6rem; }
.value { overflow-wrap: anywhere; font-weight: 600; }
.session-state { display: inline-block; padding: .35rem .65rem; border-radius: 2rem; background: #e7f6ed; color: #17653a; font-weight: 700; }
.contracts-panel { margin-top: 1rem; }
.contract-list { display: grid; gap: .75rem; margin: 1rem 0 0; padding: 0; list-style: none; }
.contract-item { padding: 1rem; border: 1px solid #e1e7ee; border-radius: .55rem; }
.contract-heading { display: flex; align-items: center; justify-content: space-between; gap: .75rem; }
.contract-heading h3 { margin: 0; overflow-wrap: anywhere; font-size: 1rem; }
.contract-status { flex: 0 0 auto; padding: .25rem .55rem; border-radius: 2rem; background: #edf2f8; color: #334b64; font-size: .85rem; }
.contract-description { margin: .7rem 0; overflow-wrap: anywhere; }
.contract-updated { margin: 0; color: #687582; font-size: .85rem; }
.contract-detail-button { margin-top: .75rem; }
.contract-details { margin-top: 1rem; padding: 1rem; border: 1px solid #d9e0e7; border-radius: .55rem; background: #fbfcfe; }
.detail-events { display: grid; gap: .6rem; margin: .75rem 0 0; padding: 0; list-style: none; }
.detail-event { padding: .75rem; border: 1px solid #e1e7ee; border-radius: .4rem; background: white; }
.detail-event p { margin: .2rem 0; overflow-wrap: anywhere; }
.detail-hash { color: #687582; font: .75rem monospace; overflow-wrap: anywhere; }
.detail-tools { margin: .3rem 0 .9rem; padding-inline-start: 1.4rem; overflow-wrap: anywhere; }
.integrity-status[data-kind="error"] { color: #a12622; }
.integrity-status[data-kind="success"] { color: #17653a; }
.integrity-status[data-kind="warning"] { color: #815400; }
.integrity-verification-result { margin-top: 1rem; padding: 1rem; border: 1px solid #cfe5d6; border-radius: .5rem; background: #f5fbf7; overflow-wrap: anywhere; }
.integrity-verification-result p { margin: .35rem 0; }
.billing-actions { display: flex; flex-wrap: wrap; gap: .75rem; margin-top: 1rem; }
.billing-actions button { flex: 0 0 auto; }
.billing-renew-form { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: .75rem; margin-top: 1rem; }
.billing-renew-form button { grid-column: 1 / -1; }
.quiet-button { margin-top: .75rem; background: #526477; }
@media (max-width: 42rem) { body { padding: 1rem; } main { margin: 2vh auto; } .dashboard-grid, .billing-renew-form { grid-template-columns: 1fr; } .topbar { align-items: flex-start; flex-direction: column; } }
"""

_SCRIPT = """
(() => {
  const form = document.getElementById("login-form");
  const signupToggle = document.getElementById("signup-toggle");
  const signupForm = document.getElementById("organization-signup-form");
  const signupBack = document.getElementById("signup-back");
  const loginPanel = document.getElementById("login-panel");
  const dashboard = document.getElementById("workspace-dashboard");
  const status = document.getElementById("status");
  const nameNode = document.getElementById("account-name");
  const emailNode = document.getElementById("account-email");
  const roleNode = document.getElementById("account-role");
  const tenantNode = document.getElementById("account-tenant");
  const contractList = document.getElementById("contract-list");
  const contractsStatus = document.getElementById("contracts-status");
  const contractsEmpty = document.getElementById("contracts-empty");
  const contractsRetry = document.getElementById("contracts-retry");
  const contractDetails = document.getElementById("contract-details");
  const contractDetailsStatus = document.getElementById("contract-details-status");
  const contractDetailsContent = document.getElementById("contract-details-content");
  const integrityCheckButton = document.getElementById("integrity-check-button");
  const integrityReportButton = document.getElementById("integrity-report-button");
  const integrityStatus = document.getElementById("integrity-status");
  const integrityVerifyForm = document.getElementById("integrity-verify-form");
  const integrityVerifyButton = document.getElementById("integrity-verify-button");
  const integrityVerifyStatus = document.getElementById("integrity-verify-status");
  const integrityVerifyResult = document.getElementById("integrity-verify-result");
  const billingStatus = document.getElementById("billing-status");
  const billingSummary = document.getElementById("billing-summary");
  const billingActions = document.getElementById("billing-actions");
  const billingCancelButton = document.getElementById("billing-cancel-button");
  const billingPastDueButton = document.getElementById("billing-past-due-button");
  const billingRenewForm = document.getElementById("billing-renew-form");
  const billingRenewButton = document.getElementById("billing-renew-button");
  const billingRenewStart = document.getElementById("billing-renew-start");
  const billingRenewEnd = document.getElementById("billing-renew-end");
  const MAX_VERIFY_REQUEST_BYTES = 16 * 1024;
  let detailRequestNumber = 0;
  let integrityRequestNumber = 0;
  let currentSubscription = null;

  function announce(message, isError = false) {
    status.textContent = message;
    status.dataset.kind = isError ? "error" : "info";
  }

  function showLogin() {
    integrityRequestNumber += 1;
    loginPanel.hidden = false;
    form.hidden = false;
    if (signupForm) {
      signupForm.reset();
      signupForm.hidden = true;
    }
    dashboard.hidden = true;
  }

  function showAccount(user) {
    nameNode.textContent = user.display_name || "";
    emailNode.textContent = user.email || "";
    roleNode.textContent = user.role || "";
    tenantNode.textContent = user.tenant_id || "";
    loginPanel.hidden = true;
    dashboard.hidden = false;
    loadContracts();
    loadBilling();
  }

  function setBillingMessage(message, isError = false) {
    billingStatus.textContent = message;
    billingStatus.dataset.kind = isError ? "error" : "info";
  }

  function appendBillingLine(label, value) {
    const line = document.createElement("p");
    const labelNode = document.createElement("strong");
    labelNode.textContent = `${label}: `;
    const valueNode = document.createElement("span");
    valueNode.textContent = value === undefined || value === null ? "—" : String(value);
    line.append(labelNode, valueNode);
    billingSummary.append(line);
  }

  function defaultRenewalRange(subscription) {
    const currentEnd = subscription && subscription.currentPeriodEnd
      ? new Date(subscription.currentPeriodEnd)
      : new Date();
    const start = new Date(currentEnd.getTime() + 60 * 1000);
    const end = new Date(start.getTime() + 30 * 24 * 60 * 60 * 1000);
    billingRenewStart.dataset.minimumStartMs = String(start.getTime());
    billingRenewStart.value = start.toISOString().slice(0, 16);
    billingRenewEnd.value = end.toISOString().slice(0, 16);
  }

  async function loadBilling() {
    currentSubscription = null;
    billingSummary.replaceChildren();
    billingActions.hidden = true;
    billingRenewForm.hidden = true;
    setBillingMessage("جار تحميل الاشتراك...");
    try {
      const response = await fetch("/v1/billing/subscription", {
        method: "GET",
        credentials: "same-origin",
        cache: "no-store"
      });
      if (response.status === 401) {
        form.reset();
        showLogin();
        announce("انتهت الجلسة. سجّل الدخول مجددًا.", true);
        return;
      }
      if (response.status === 404) {
        setBillingMessage("لا يوجد اشتراك حالي لهذا المستأجر.");
        return;
      }
      if (response.status === 503) {
        setBillingMessage("خدمة الاشتراكات غير متاحة في قاعدة البيانات الحالية.", true);
        return;
      }
      if (!response.ok) throw new Error("billing_unavailable");
      const payload = await response.json();
      if (!payload.subscription) throw new Error("invalid_billing_response");
      currentSubscription = payload.subscription;
      appendBillingLine("الخطة", currentSubscription.plan ? currentSubscription.plan.code : "");
      appendBillingLine("الحالة", currentSubscription.status);
      appendBillingLine("معرّف الاشتراك", currentSubscription.subscriptionId);
      appendBillingLine("نهاية الفترة", currentSubscription.currentPeriodEnd);
      appendBillingLine("الإلغاء عند نهاية الفترة", currentSubscription.cancelAtPeriodEnd);
      defaultRenewalRange(currentSubscription);
      billingActions.hidden = false;
      billingRenewForm.hidden = false;
      setBillingMessage("تم تحميل الاشتراك الحالي.");
    } catch (_error) {
      setBillingMessage("تعذر تحميل الاشتراك الآن.", true);
    }
  }

  function idempotencyKey(prefix) {
    const random = Math.random().toString(36).slice(2);
    return `${prefix}-${Date.now()}-${random}`;
  }

  async function postBillingCommand(path, payload, keyPrefix) {
    const response = await fetch(path, {
      method: "POST",
      credentials: "same-origin",
      cache: "no-store",
      headers: {
        "Content-Type": "application/json",
        "Idempotency-Key": idempotencyKey(keyPrefix)
      },
      body: JSON.stringify(payload)
    });
    if (response.status === 401) {
      form.reset();
      showLogin();
      announce("انتهت الجلسة. سجّل الدخول مجددًا.", true);
      return null;
    }
    if (response.status === 403) {
      setBillingMessage("هذا الحساب لا يملك صلاحية إدارة الاشتراك.", true);
      return null;
    }
    if (!response.ok) {
      setBillingMessage("تعذر تنفيذ أمر الاشتراك. راجع الحالة الحالية وحاول مجددًا.", true);
      return null;
    }
    return response.json();
  }

  async function scheduleBillingCancel() {
    if (!currentSubscription) return;
    billingCancelButton.disabled = true;
    setBillingMessage("جار جدولة الإلغاء...");
    try {
      const result = await postBillingCommand(
        "/v1/billing/subscription/cancel",
        { subscriptionId: currentSubscription.subscriptionId, atPeriodEnd: true },
        "ui-cancel"
      );
      if (!result) return;
      setBillingMessage(`تم تسجيل ${result.event.type}.`);
      await loadBilling();
    } finally {
      billingCancelButton.disabled = false;
    }
  }

  async function markBillingPastDue() {
    if (!currentSubscription) return;
    billingPastDueButton.disabled = true;
    setBillingMessage("جار تحديث حالة الاشتراك...");
    try {
      const result = await postBillingCommand(
        "/v1/billing/subscription/past-due",
        { subscriptionId: currentSubscription.subscriptionId },
        "ui-past-due"
      );
      if (!result) return;
      setBillingMessage(`تم تسجيل ${result.event.type}.`);
      await loadBilling();
    } finally {
      billingPastDueButton.disabled = false;
    }
  }

  async function renewBilling(event) {
    event.preventDefault();
    if (!currentSubscription) return;
    billingRenewButton.disabled = true;
    setBillingMessage("جار تجديد الاشتراك...");
    try {
      const start = new Date(billingRenewStart.value);
      const end = new Date(billingRenewEnd.value);
      if (!Number.isFinite(start.getTime()) || !Number.isFinite(end.getTime()) || end <= start) {
        setBillingMessage("تحقق من تاريخ بداية ونهاية الفترة الجديدة.", true);
        return;
      }
      const minimumStart = Number(billingRenewStart.dataset.minimumStartMs || "0");
      if (Number.isFinite(minimumStart) && minimumStart > 0 && start.getTime() < minimumStart) {
        setBillingMessage("يجب أن تبدأ الفترة الجديدة بعد نهاية الفترة الحالية بدقيقة على الأقل.", true);
        defaultRenewalRange(currentSubscription);
        return;
      }
      const result = await postBillingCommand(
        "/v1/billing/subscription/renew",
        {
          subscriptionId: currentSubscription.subscriptionId,
          periodStart: start.toISOString(),
          periodEnd: end.toISOString()
        },
        "ui-renew"
      );
      if (!result) return;
      setBillingMessage(`تم تسجيل ${result.event.type}.`);
      await loadBilling();
    } finally {
      billingRenewButton.disabled = false;
    }
  }

  async function loadContracts() {
    detailRequestNumber += 1;
    integrityRequestNumber += 1;
    contractDetails.hidden = true;
    contractList.hidden = false;
    contractList.replaceChildren();
    contractsEmpty.hidden = true;
    contractsRetry.hidden = true;
    contractsStatus.textContent = "جار تحميل العقود...";
    try {
      const response = await fetch("/v1/contracts", {
        method: "GET",
        credentials: "same-origin",
        cache: "no-store"
      });
      if (response.status === 401) {
        form.reset();
        showLogin();
        announce("انتهت الجلسة. سجّل الدخول مجددًا.", true);
        return;
      }
      if (!response.ok) throw new Error("contract_list_unavailable");
      const payload = await response.json();
      if (!Array.isArray(payload.contracts)) throw new Error("invalid_contract_list");
      contractsStatus.textContent = `عدد العقود المعروضة: ${payload.contracts.length}`;
      if (payload.contracts.length === 0) {
        contractsEmpty.hidden = false;
        return;
      }
      for (const contract of payload.contracts) {
        const item = document.createElement("li");
        item.className = "contract-item";
        const heading = document.createElement("div");
        heading.className = "contract-heading";
        const title = document.createElement("h3");
        title.textContent = contract.contractId || "—";
        const state = document.createElement("span");
        state.className = "contract-status";
        state.textContent = contract.status || "غير محدد";
        const description = document.createElement("p");
        description.className = "contract-description";
        description.textContent = contract.description || "لا يوجد وصف للعقد.";
        const updated = document.createElement("p");
        updated.className = "contract-updated";
        updated.textContent = contract.updatedAt ? `آخر تحديث: ${contract.updatedAt}` : "";
        const detailsButton = document.createElement("button");
        detailsButton.type = "button";
        detailsButton.className = "contract-detail-button";
        detailsButton.textContent = "عرض التفاصيل وسجل الأحداث";
        detailsButton.addEventListener("click", () => loadContractDetail(contract.contractId));
        heading.append(title, state);
        item.append(heading, description, updated, detailsButton);
        contractList.append(item);
      }
    } catch (_error) {
      contractsStatus.textContent = "تعذر تحميل العقود الآن.";
      contractsRetry.hidden = false;
    }
  }

  function appendDetailLine(parent, label, value) {
    const line = document.createElement("p");
    const labelNode = document.createElement("strong");
    labelNode.textContent = `${label}: `;
    const valueNode = document.createElement("span");
    valueNode.textContent = value || "—";
    line.append(labelNode, valueNode);
    parent.append(line);
  }

  function appendToolGroup(parent, label, tools) {
    const heading = document.createElement("h4");
    heading.textContent = label;
    parent.append(heading);
    if (!Array.isArray(tools) || tools.length === 0) {
      const empty = document.createElement("p");
      empty.className = "muted";
      empty.textContent = "لا توجد عناصر.";
      parent.append(empty);
      return;
    }
    const list = document.createElement("ul");
    list.className = "detail-tools";
    for (const tool of tools) {
      const item = document.createElement("li");
      item.textContent = typeof tool === "string" ? tool : "";
      list.append(item);
    }
    parent.append(list);
  }

  async function loadContractDetail(contractId) {
    const requestNumber = ++detailRequestNumber;
    integrityRequestNumber += 1;
    integrityCheckButton.disabled = false;
    integrityStatus.textContent = "";
    integrityStatus.dataset.kind = "info";
    contractList.hidden = true;
    contractsRetry.hidden = true;
    contractDetails.hidden = false;
    contractDetailsContent.replaceChildren();
    contractDetailsStatus.textContent = "جار تحميل تفاصيل العقد...";
    try {
      const query = new URLSearchParams({ contract_id: contractId });
      const response = await fetch(`/v1/contracts/detail?${query.toString()}`, {
        method: "GET",
        credentials: "same-origin",
        cache: "no-store"
      });
      if (requestNumber !== detailRequestNumber) return;
      if (response.status === 401) {
        form.reset();
        showLogin();
        announce("انتهت الجلسة. سجّل الدخول مجددًا.", true);
        return;
      }
      if (response.status === 404) {
        contractDetailsStatus.textContent = "العقد غير موجود أو لا يمكن الوصول إليه.";
        return;
      }
      if (!response.ok) throw new Error("contract_detail_unavailable");
      const payload = await response.json();
      if (!payload.contract || !Array.isArray(payload.events)) throw new Error("invalid_contract_detail");
      const contract = payload.contract;
      const heading = document.createElement("h3");
      heading.textContent = contract.contractId || "تفاصيل العقد";
      contractDetailsContent.append(heading);
      appendDetailLine(contractDetailsContent, "الحالة", contract.status);
      appendDetailLine(contractDetailsContent, "الوصف", contract.description);
      appendDetailLine(contractDetailsContent, "آخر تحديث", contract.updatedAt);
      const issuer = contract.issuer || {};
      appendDetailLine(contractDetailsContent, "نوع المُصدر", issuer.type);
      appendDetailLine(contractDetailsContent, "معرّف المُصدر", issuer.id);
      appendDetailLine(contractDetailsContent, "اسم المُصدر", issuer.displayName);

      const permissionsHeading = document.createElement("h3");
      permissionsHeading.textContent = "الصلاحيات";
      contractDetailsContent.append(permissionsHeading);
      const permissions = contract.permissions || {};
      appendToolGroup(contractDetailsContent, "الأدوات المسموحة", permissions.allowedTools);
      appendToolGroup(contractDetailsContent, "الأدوات الممنوعة", permissions.deniedTools);
      appendToolGroup(contractDetailsContent, "أدوات المحاكاة فقط", permissions.simulateOnlyTools);

      const eventsHeading = document.createElement("h3");
      eventsHeading.textContent = "سجل الأحداث";
      contractDetailsContent.append(eventsHeading);
      if (payload.eventsHaveMore) {
        const more = document.createElement("p");
        more.className = "muted";
        more.textContent = `يُعرض أحدث ${payload.eventsLimit || 100} حدث.`;
        contractDetailsContent.append(more);
      }
      if (payload.events.length === 0) {
        const empty = document.createElement("p");
        empty.className = "muted";
        empty.textContent = "لا توجد أحداث مسجلة لهذا العقد.";
        contractDetailsContent.append(empty);
      } else {
        const list = document.createElement("ol");
        list.className = "detail-events";
        for (const event of payload.events) {
          const item = document.createElement("li");
          item.className = "detail-event";
          appendDetailLine(item, "الترتيب", String(event.sequence ?? ""));
          appendDetailLine(item, "النوع", event.type);
          appendDetailLine(item, "الوقت", event.timestamp);
          const hash = document.createElement("p");
          hash.className = "detail-hash";
          hash.textContent = event.hash ? `البصمة: ${event.hash}` : "";
          item.append(hash);
          list.append(item);
        }
        contractDetailsContent.append(list);
      }
      contractDetailsStatus.textContent = `عدد الأحداث المعروضة: ${payload.events.length}`;
    } catch (_error) {
      if (requestNumber === detailRequestNumber) {
        contractDetailsStatus.textContent = "تعذر تحميل تفاصيل العقد الآن.";
      }
    }
  }

  async function checkEventIntegrity() {
    const requestNumber = ++integrityRequestNumber;
    integrityCheckButton.disabled = true;
    integrityStatus.textContent = "جار فحص سلسلة أحداث مساحة المستأجر...";
    integrityStatus.dataset.kind = "info";
    try {
      const response = await fetch("/v1/events/integrity", {
        method: "GET",
        credentials: "same-origin",
        cache: "no-store"
      });
      if (requestNumber !== integrityRequestNumber) return;
      if (response.status === 401) {
        form.reset();
        showLogin();
        announce("انتهت الجلسة. سجّل الدخول مجددًا.", true);
        return;
      }
      if (!response.ok) throw new Error("event_integrity_unavailable");
      const result = await response.json();
      if (result.status === "verified") {
        integrityStatus.textContent = `اتساق السلسلة سليم: تم فحص ${result.checkedEvents} حدثًا.`;
        integrityStatus.dataset.kind = "success";
      } else if (result.status === "failed") {
        integrityStatus.textContent = `فشل اتساق السلسلة عند الحدث رقم ${result.failedSequence}.`;
        integrityStatus.dataset.kind = "error";
      } else if (result.status === "not_checked") {
        integrityStatus.textContent = `لم تكتمل المراجعة: تجاوز السجل حد ${result.verificationLimit} حدث.`;
        integrityStatus.dataset.kind = "warning";
      } else {
        throw new Error("invalid_integrity_response");
      }
    } catch (_error) {
      if (requestNumber === integrityRequestNumber) {
        integrityStatus.textContent = "تعذر فحص سجل الأحداث الآن.";
        integrityStatus.dataset.kind = "error";
      }
    } finally {
      if (requestNumber === integrityRequestNumber) integrityCheckButton.disabled = false;
    }
  }

  async function downloadIntegrityReport() {
    integrityReportButton.disabled = true;
    integrityStatus.textContent = "جار إعداد تقرير اتساق السلسلة...";
    integrityStatus.dataset.kind = "info";
    try {
      const response = await fetch("/v1/events/integrity/report", {
        method: "GET",
        credentials: "same-origin",
        cache: "no-store"
      });
      if (response.status === 401) {
        form.reset();
        showLogin();
        announce("انتهت الجلسة. سجّل الدخول مجددًا.", true);
        return;
      }
      if (!response.ok) throw new Error("event_integrity_report_unavailable");
      const report = await response.json();
      if (report.format !== "prooflayer-event-integrity-report/0.1") {
        throw new Error("invalid_event_integrity_report");
      }
      const blob = new Blob([JSON.stringify(report, null, 2)], {
        type: "application/json;charset=utf-8"
      });
      const objectUrl = URL.createObjectURL(blob);
      const link = document.createElement("a");
      link.href = objectUrl;
      link.download = "prooflayer-event-integrity-report.json";
      document.body.append(link);
      link.click();
      link.remove();
      window.setTimeout(() => URL.revokeObjectURL(objectUrl), 1000);
      integrityStatus.textContent = "تم تنزيل التقرير. راجع حالة الفحص والتنبيه بأنه غير موقّع.";
      integrityStatus.dataset.kind = "success";
    } catch (_error) {
      integrityStatus.textContent = "تعذر إنشاء تقرير الاتساق الآن.";
      integrityStatus.dataset.kind = "error";
    } finally {
      integrityReportButton.disabled = false;
    }
  }

  function containsPrivateKeyMaterial(value) {
    if (Array.isArray(value)) return value.some(containsPrivateKeyMaterial);
    if (!value || typeof value !== "object") return false;
    return Object.entries(value).some(([key, child]) =>
      /private|secret|password|seed/i.test(key) || containsPrivateKeyMaterial(child)
    );
  }

  function appendVerificationValue(parent, label, value) {
    const line = document.createElement("p");
    const labelNode = document.createElement("strong");
    labelNode.textContent = `${label}: `;
    const valueNode = document.createElement("span");
    valueNode.textContent = value === undefined || value === null ? "—" : String(value);
    line.append(labelNode, valueNode);
    parent.append(line);
  }

  async function verifySignedIntegrityReport(event) {
    event.preventDefault();
    integrityVerifyButton.disabled = true;
    integrityVerifyResult.replaceChildren();
    integrityVerifyResult.hidden = true;
    integrityVerifyStatus.textContent = "جار التحقق من التقرير والتوقيع...";
    integrityVerifyStatus.dataset.kind = "info";
    try {
      const reportFile = document.getElementById("integrity-verify-report").files[0];
      const keyringFile = document.getElementById("integrity-verify-keyring").files[0];
      if (!reportFile || !keyringFile) throw new Error("verification_files_required");
      if (reportFile.size + keyringFile.size > MAX_VERIFY_REQUEST_BYTES) {
        throw new Error("verification_files_too_large");
      }
      const [report, publicKeyring] = await Promise.all([
        reportFile.text().then(JSON.parse),
        keyringFile.text().then(JSON.parse)
      ]);
      if (!report || typeof report !== "object" || Array.isArray(report) ||
          !publicKeyring || typeof publicKeyring !== "object" || Array.isArray(publicKeyring)) {
        throw new Error("verification_json_object_required");
      }
      if (containsPrivateKeyMaterial(publicKeyring) || containsPrivateKeyMaterial(report)) {
        throw new Error("private_material_rejected");
      }
      const body = JSON.stringify({ report, publicKeyring });
      if (new Blob([body]).size > MAX_VERIFY_REQUEST_BYTES) {
        throw new Error("verification_files_too_large");
      }
      const response = await fetch("/v1/events/integrity/report/verify", {
        method: "POST",
        credentials: "same-origin",
        cache: "no-store",
        headers: { "Content-Type": "application/json" },
        body
      });
      if (response.status === 401) {
        form.reset();
        showLogin();
        announce("انتهت الجلسة. سجّل الدخول مجددًا.", true);
        return;
      }
      if (response.status === 422) {
        integrityVerifyStatus.textContent = "تعذّر التحقق: التقرير أو المفتاح العام غير مطابقين، أو أن التوقيع غير صالح.";
        integrityVerifyStatus.dataset.kind = "error";
        return;
      }
      if (!response.ok) throw new Error("verification_request_failed");
      const result = await response.json();
      if (result.valid !== true) throw new Error("invalid_verification_response");
      integrityVerifyStatus.textContent = "التوقيع صحيح وفق ملف المفتاح العام المحدد.";
      integrityVerifyStatus.dataset.kind = "success";
      appendVerificationValue(integrityVerifyResult, "حالة التقرير", result.status);
      appendVerificationValue(integrityVerifyResult, "الأحداث المفحوصة", result.checkedEvents);
      appendVerificationValue(integrityVerifyResult, "معرّف المستأجر", result.tenantId);
      appendVerificationValue(integrityVerifyResult, "وقت التوقيع", result.signedAt);
      appendVerificationValue(integrityVerifyResult, "مستوى الثقة", result.trustLevel);
      appendVerificationValue(integrityVerifyResult, "معرّف المفتاح", result.keyId);
      if (result.rootHash) appendVerificationValue(integrityVerifyResult, "بصمة الجذر", result.rootHash);
      integrityVerifyResult.hidden = false;
    } catch (error) {
      const messages = {
        verification_files_required: "اختر ملف التقرير الموقّع وملف المفتاح العام.",
        verification_files_too_large: "حجم الملفين أكبر من الحد المسموح للتحقق.",
        private_material_rejected: "لا يمكن إرسال محتوى يحتوي على مفتاح خاص أو سر. اختر تقريرًا موقّعًا وملف المفتاح العام فقط.",
        verification_json_object_required: "يجب أن يحتوي كل ملف على كائن JSON صالح.",
        SyntaxError: "أحد الملفين ليس JSON صالحًا."
      };
      integrityVerifyStatus.textContent = messages[error.message] || messages[error.name] || "تعذّر قراءة الملفين أو إتمام التحقق.";
      integrityVerifyStatus.dataset.kind = "error";
    } finally {
      integrityVerifyButton.disabled = false;
    }
  }

  async function loadSession() {
    try {
      const response = await fetch("/v1/auth/me", {
        method: "GET",
        credentials: "same-origin",
        cache: "no-store"
      });
      if (response.status === 401) {
        showLogin();
        announce("أدخل بياناتك لتسجيل الدخول.");
        return;
      }
      if (!response.ok) throw new Error("session_unavailable");
      const payload = await response.json();
      if (!payload.user) throw new Error("invalid_session_response");
      showAccount(payload.user);
      announce("أنت مسجل الدخول.");
    } catch (_error) {
      showLogin();
      announce("تعذر الاتصال بالخدمة. حاول مرة أخرى.", true);
    }
  }

  form.addEventListener("submit", async (event) => {
    event.preventDefault();
    const submit = form.querySelector("button[type=submit]");
    submit.disabled = true;
    announce("جارٍ التحقق من بيانات الدخول...");
    const payload = {
      tenant_slug: form.elements.tenant_slug.value.trim(),
      email: form.elements.email.value.trim(),
      password: form.elements.password.value
    };
    try {
      const response = await fetch("/v1/auth/login", {
        method: "POST",
        credentials: "same-origin",
        cache: "no-store",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(payload)
      });
      form.elements.password.value = "";
      if (response.status === 401) {
        announce("بيانات الدخول غير صحيحة أو الحساب غير متاح.", true);
        return;
      }
      if (!response.ok) {
        announce("تعذر تسجيل الدخول. تحقق من الحقول وحاول مجددًا.", true);
        return;
      }
      const result = await response.json();
      if (!result.user) throw new Error("invalid_login_response");
      showAccount(result.user);
      announce("تم تسجيل الدخول.");
    } catch (_error) {
      announce("تعذر الاتصال بالخدمة. حاول مرة أخرى.", true);
    } finally {
      submit.disabled = false;
    }
  });

  if (signupToggle && signupForm && signupBack) {
    signupToggle.addEventListener("click", () => {
      form.hidden = true;
      signupForm.hidden = false;
      announce("أدخل بيانات المؤسسة والمالك لإنشاء مساحة عمل جديدة.");
    });
    signupBack.addEventListener("click", () => {
      signupForm.reset();
      signupForm.hidden = true;
      form.hidden = false;
      announce("تسجيل الدخول إلى مساحة العمل.");
    });
    signupForm.addEventListener("submit", async (event) => {
      event.preventDefault();
      const submit = signupForm.querySelector("button[type=submit]");
      submit.disabled = true;
      announce("جار إنشاء مساحة العمل والحساب الأول...");
      const payload = {
        organization_name: signupForm.elements.organization_name.value.trim(),
        tenant_slug: signupForm.elements.tenant_slug.value.trim(),
        display_name: signupForm.elements.display_name.value.trim(),
        email: signupForm.elements.email.value.trim(),
        password: signupForm.elements.password.value
      };
      try {
        const response = await fetch("/v1/auth/register-organization", {
          method: "POST",
          credentials: "same-origin",
          cache: "no-store",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify(payload)
        });
        signupForm.elements.password.value = "";
        if (response.status === 409) {
          announce("معرّف مساحة العمل مستخدم. اختر معرّفًا آخر.", true);
          return;
        }
        if (response.status === 404) {
          announce("إنشاء مساحة عمل جديدة غير مفعّل على هذه الخدمة.", true);
          return;
        }
        if (response.status === 400) {
          announce("تحقق من الاسم والبريد ومعرّف مساحة العمل وكلمة المرور.", true);
          return;
        }
        if (!response.ok) throw new Error("organization_signup_failed");
        const result = await response.json();
        if (!result.user || result.user.role !== "owner") throw new Error("invalid_signup_response");
        signupForm.reset();
        showAccount(result.user);
        announce("تم إنشاء مساحة العمل وحساب المالك وتسجيل الدخول.");
      } catch (_error) {
        announce("تعذر إنشاء مساحة العمل الآن. حاول مرة أخرى لاحقًا.", true);
      } finally {
        submit.disabled = false;
      }
    });
  }

  document.getElementById("logout-button").addEventListener("click", async () => {
    const button = document.getElementById("logout-button");
    button.disabled = true;
    try {
      const response = await fetch("/v1/auth/logout", {
        method: "POST",
        credentials: "same-origin",
        cache: "no-store",
        headers: { "Content-Type": "application/json" },
        body: "{}"
      });
      if (response.status === 401) {
        form.reset();
        showLogin();
        announce("انتهت الجلسة. سجّل الدخول مجددًا.");
        return;
      }
      if (response.status !== 204) throw new Error("logout_failed");
      form.reset();
      showLogin();
      announce("تم تسجيل الخروج.");
    } catch (_error) {
      announce("تعذر إنهاء الجلسة. حاول مرة أخرى.", true);
    } finally {
      button.disabled = false;
    }
  });

  contractsRetry.addEventListener("click", loadContracts);
  billingCancelButton.addEventListener("click", scheduleBillingCancel);
  billingPastDueButton.addEventListener("click", markBillingPastDue);
  billingRenewForm.addEventListener("submit", renewBilling);
  document.getElementById("contract-details-back").addEventListener("click", () => {
    detailRequestNumber += 1;
    integrityRequestNumber += 1;
    contractDetails.hidden = true;
    contractList.hidden = false;
  });
  integrityCheckButton.addEventListener("click", checkEventIntegrity);
  integrityReportButton.addEventListener("click", downloadIntegrityReport);
  integrityVerifyForm.addEventListener("submit", verifySignedIntegrityReport);

  loadSession();
})();
"""


def _csp_hash(content: str) -> str:
    digest = hashlib.sha256(content.encode("utf-8")).digest()
    return "'sha256-" + base64.b64encode(digest).decode("ascii") + "'"


_PAGE = f"""<!doctype html>
<html lang="ar" dir="rtl">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <meta name="referrer" content="no-referrer">
  <title>تسجيل الدخول - ProofLayer</title>
  <style>{_STYLE}</style>
</head>
<body>
  <main>
    <p id="status" role="status" aria-live="polite"></p>
    <section id="login-panel" aria-labelledby="login-heading">
      <p class="eyebrow">PROOFLAYER</p>
      <h1 id="login-heading">تسجيل الدخول</h1>
      <p class="muted">تسجيل الدخول إلى مساحة العمل</p>
      <form id="login-form" autocomplete="on">
        <label for="tenant_slug">معرّف المستأجر</label>
        <input id="tenant_slug" name="tenant_slug" autocomplete="organization" required maxlength="63">
        <label for="email">البريد الإلكتروني</label>
        <input id="email" name="email" type="email" autocomplete="username" required maxlength="320">
        <label for="password">كلمة المرور</label>
        <input id="password" name="password" type="password" autocomplete="current-password" required maxlength="1024">
        <button type="submit">تسجيل الدخول</button>
      </form>
      <!-- organization-signup-slot -->
    </section>
    <section id="workspace-dashboard" hidden aria-labelledby="workspace-heading">
      <header class="topbar">
        <div>
          <p class="eyebrow">PROOFLAYER</p>
          <h1 id="workspace-heading">مساحة العمل</h1>
          <p class="muted">مرحبًا، <span id="account-name"></span></p>
        </div>
        <button id="logout-button" type="button">تسجيل الخروج</button>
      </header>
      <div class="dashboard-grid">
        <section class="card" aria-labelledby="profile-heading">
          <h2 id="profile-heading">الحساب</h2>
          <p class="muted">البريد الإلكتروني</p>
          <p class="value" id="account-email"></p>
          <p class="muted">الدور</p>
          <p class="value" id="account-role"></p>
        </section>
        <section class="card" aria-labelledby="tenant-heading">
          <h2 id="tenant-heading">مساحة المستأجر</h2>
          <p class="muted">معرّف المستأجر</p>
          <p class="value" id="account-tenant"></p>
        </section>
        <section class="card" aria-labelledby="session-heading">
          <h2 id="session-heading">الجلسة</h2>
          <p><span class="session-state">نشطة</span></p>
          <p class="muted">تم التحقق من الجلسة الحالية.</p>
        </section>
      </div>
      <section class="card contracts-panel" aria-labelledby="contracts-heading">
        <h2 id="contracts-heading">العقود</h2>
        <p id="contracts-status" class="muted" aria-live="polite">جار تحميل العقود...</p>
        <p id="contracts-empty" class="muted" hidden>لا توجد عقود في مساحة هذا المستأجر.</p>
        <ul id="contract-list" class="contract-list" aria-label="قائمة العقود"></ul>
        <button id="contracts-retry" class="quiet-button" type="button" hidden>إعادة المحاولة</button>
        <section id="contract-details" class="contract-details" aria-labelledby="contract-details-heading" hidden>
          <button id="contract-details-back" class="quiet-button" type="button">العودة إلى العقود</button>
          <h2 id="contract-details-heading">تفاصيل العقد</h2>
          <p id="contract-details-status" class="muted" aria-live="polite"></p>
          <button id="integrity-check-button" class="quiet-button" type="button">تحقق من اتساق سجل أحداث المستأجر</button>
          <button id="integrity-report-button" class="quiet-button" type="button">تنزيل تقرير الاتساق JSON</button>
          <p id="integrity-status" class="integrity-status muted" role="status" aria-live="polite"></p>
          <div id="contract-details-content"></div>
        </section>
      </section>
      <section class="card contracts-panel" aria-labelledby="billing-heading">
        <h2 id="billing-heading">إدارة الاشتراك</h2>
        <p id="billing-status" class="integrity-status muted" role="status" aria-live="polite">جار تحميل الاشتراك...</p>
        <div id="billing-summary" class="contract-details"></div>
        <div id="billing-actions" class="billing-actions" hidden>
          <button id="billing-cancel-button" type="button">جدولة الإلغاء عند نهاية الفترة</button>
          <button id="billing-past-due-button" class="quiet-button" type="button">تحديد Past due</button>
        </div>
        <form id="billing-renew-form" class="billing-renew-form" hidden>
          <label for="billing-renew-start">بداية الفترة الجديدة</label>
          <input id="billing-renew-start" type="datetime-local" required>
          <label for="billing-renew-end">نهاية الفترة الجديدة</label>
          <input id="billing-renew-end" type="datetime-local" required>
          <button id="billing-renew-button" type="submit">تجديد الاشتراك</button>
        </form>
      </section>
      <section class="card contracts-panel" aria-labelledby="integrity-verify-heading">
        <h2 id="integrity-verify-heading">التحقق من تقرير اتساق موقّع</h2>
        <p class="muted">اختر التقرير الموقّع وملف المفتاح العام الذي تثق به. تُرسل الملفات إلى خدمة ProofLayer المحلية للتحقق فقط ولا تُحفظ.</p>
        <form id="integrity-verify-form">
          <label for="integrity-verify-report">التقرير الموقّع (JSON)</label>
          <input id="integrity-verify-report" type="file" accept=".json,application/json" required>
          <label for="integrity-verify-keyring">ملف المفتاح العام الموثوق (JSON)</label>
          <input id="integrity-verify-keyring" type="file" accept=".json,application/json" required>
          <button id="integrity-verify-button" type="submit">تحقق من التوقيع</button>
        </form>
        <p id="integrity-verify-status" class="integrity-status muted" role="status" aria-live="polite"></p>
        <div id="integrity-verify-result" class="integrity-verification-result" hidden></div>
      </section>
    </section>
  </main>
  <script>{_SCRIPT}</script>
</body>
</html>
"""


def browser_login_response(*, signup_enabled: bool = False) -> AuthHTTPResponse:
    """Return the local login page with a strict, self-contained CSP."""
    signup_markup = ""
    if signup_enabled:
        signup_markup = """
      <button id="signup-toggle" class="quiet-button" type="button">إنشاء مؤسسة ومساحة عمل</button>
      <form id="organization-signup-form" autocomplete="on" hidden>
        <h2>إنشاء مساحة عمل</h2>
        <label for="organization_name">اسم المؤسسة</label>
        <input id="organization_name" name="organization_name" autocomplete="organization" required maxlength="200">
        <label for="organization_tenant_slug">معرّف مساحة العمل</label>
        <input id="organization_tenant_slug" name="tenant_slug" autocomplete="off" required maxlength="63" pattern="[A-Za-z0-9]+(-[A-Za-z0-9]+)*">
        <label for="signup_display_name">اسم المالك</label>
        <input id="signup_display_name" name="display_name" autocomplete="name" required maxlength="200">
        <label for="signup_email">البريد الإلكتروني</label>
        <input id="signup_email" name="email" type="email" autocomplete="email" required maxlength="320">
        <label for="signup_password">كلمة المرور (12 محرفًا على الأقل)</label>
        <input id="signup_password" name="password" type="password" autocomplete="new-password" required minlength="12" maxlength="1024">
        <button type="submit">إنشاء الحساب</button>
        <button id="signup-back" class="quiet-button" type="button">العودة إلى تسجيل الدخول</button>
      </form>
        """
    page = _PAGE.replace("<!-- organization-signup-slot -->", signup_markup)
    policy = "; ".join(
        (
            "default-src 'none'",
            "base-uri 'none'",
            "connect-src 'self'",
            "form-action 'self'",
            "frame-ancestors 'none'",
            "object-src 'none'",
            f"script-src {_csp_hash(_SCRIPT)}",
            f"style-src {_csp_hash(_STYLE)}",
        )
    )
    return AuthHTTPResponse(
        200,
        page.encode("utf-8"),
        (
            ("Content-Type", "text/html; charset=utf-8"),
            ("Cache-Control", "no-store"),
            ("X-Content-Type-Options", "nosniff"),
            ("Content-Security-Policy", policy),
            ("Referrer-Policy", "no-referrer"),
            ("X-Frame-Options", "DENY"),
            ("Permissions-Policy", "camera=(), geolocation=(), microphone=()"),
        ),
    )
