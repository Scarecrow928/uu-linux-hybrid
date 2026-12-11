import { $, api, busy, setChecks } from "./ui.js";

const loginDialog = $("#login-dialog");
export let accountStatus;
let accountChanged;
let qrRequest = 0;
let smsAttempt;
let resendAt = 0;

export function initializeAccount(onChange) {
  accountChanged = onChange;
  loadAccount();
}

function renderAccount() {
  const { authenticated, restoring, persisted, notice, account_label, can_retry_restore, smsAvailable, membership } = accountStatus ?? {};
  const membershipLabel = { inactive: "未开通会员", trial: "高级试用会员", advanced: "高级会员", global: "全球会员" }[membership];
  $("#use-sms").disabled = !smsAvailable;
  if (!smsAvailable) selectLoginMethod(false);
  $("#open-login").hidden = Boolean(authenticated);
  $("#open-login").disabled = Boolean(restoring);
  $("#open-login").textContent = restoring ? "恢复会话中" : "登录";
  $("#account-link").hidden = !authenticated;
  $("#account-label").textContent = account_label || "网易账号";
  $("#account-id").textContent = account_label || "";
  $("#account-login").hidden = Boolean(authenticated || restoring);
  $("#sms-restore").hidden = !can_retry_restore;
  $("#sms-logout").hidden = !authenticated;
  setChecks($("#account-checks"), [
    ["登录状态", authenticated ? "已登录" : restoring ? "恢复中" : "未登录"],
    ["本地会话", persisted ? "加密保存" : "未保存"],
    ...(authenticated && membershipLabel ? [["会员状态", membershipLabel]] : []),
  ]);
  $("#account-notice").textContent = notice || "";
}

async function loadAccount() {
  try {
    accountStatus = { ...await api("sms/status"), smsAvailable: true };
    if ($("#use-sms").disabled) selectLoginMethod(true);
    if (accountStatus.restoring) setTimeout(loadAccount, 700);
  } catch (error) {
    if (error.status === 409) {
      setTimeout(loadAccount, 700);
      return;
    }
    accountStatus = { notice: error.status === 404 ? "当前服务未启用手机号登录。" : error.message };
  }
  renderAccount();
  accountChanged();
}

export function openLogin() {
  if (accountStatus?.authenticated) {
    location.hash = "#account";
  } else if (!loginDialog.open) {
    if (!accountStatus?.smsAvailable) selectLoginMethod(false);
    loginDialog.showModal();
    if (!$("#sms-form").hidden) $("#phone").focus();
  }
}

for (const selector of ["#open-login", "#account-login"]) {
  $(selector).addEventListener("click", openLogin);
}
$("#sms-restore").addEventListener("click", () => busy($("#sms-restore"), "#account-notice", "正在恢复…", async () => {
  await api("sms/restore", "POST");
  await loadAccount();
}));
$("#sms-logout").addEventListener("click", () => {
  if (!window.confirm("登出会删除本机保存的会话。确定登出？")) return;
  busy($("#sms-logout"), "#account-notice", "正在登出…", async () => {
    await api("sms/logout", "POST");
    smsAttempt = undefined;
    $("#sms-form").reset();
    $("#sms-code").disabled = true;
    $("#sms-verify").disabled = true;
    await loadAccount();
  });
});

function selectLoginMethod(isSms) {
  $("#use-sms").setAttribute("aria-pressed", isSms);
  $("#use-qr").setAttribute("aria-pressed", !isSms);
  $("#sms-availability").hidden = Boolean(accountStatus?.smsAvailable);
  $("#sms-form").hidden = !isSms;
  $("#qr-form").hidden = isSms;
  if (isSms) qrRequest += 1;
}
$("#use-sms").addEventListener("click", () => selectLoginMethod(true));
$("#use-qr").addEventListener("click", () => selectLoginMethod(false));
$("#phone").addEventListener("input", () => {
  smsAttempt = undefined;
  $("#sms-code").value = "";
  $("#sms-code").disabled = true;
  $("#sms-verify").disabled = true;
});

function updateResend() {
  const seconds = Math.max(0, Math.ceil((resendAt - Date.now()) / 1000));
  $("#sms-send").disabled = seconds > 0;
  $("#sms-send").textContent = seconds ? `${seconds} 秒后重试` : "获取验证码";
  if (seconds) setTimeout(updateResend, 1000);
}
$("#sms-send").addEventListener("click", async () => {
  if (!accountStatus?.smsAvailable) return;
  const phone = $("#phone").value.trim();
  if (!/^1\d{10}$/.test(phone)) {
    $("#sms-status").textContent = "请输入 11 位中国大陆手机号。";
    $("#phone").focus();
    return;
  }
  if (Date.now() < resendAt) return;
  $("#phone").readOnly = true;
  await busy($("#sms-send"), "#sms-status", "正在向网易请求验证码…", async () => {
    const { result, attempt } = await api("sms/send", "POST", { phone });
    resendAt = Date.now() + 60000;
    if (result !== 200 || !attempt) {
      $("#sms-status").textContent = `网易发码结果 ${result}。`;
      return;
    }
    smsAttempt = attempt;
    $("#sms-code").disabled = false;
    $("#sms-verify").disabled = false;
    $("#sms-status").textContent = "网易已接受发码请求，请查看手机短信。";
    $("#sms-code").focus();
  });
  $("#phone").readOnly = false;
  updateResend();
});
$("#sms-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  if (!accountStatus?.smsAvailable || !smsAttempt || $("#sms-verify").disabled) return;
  const code = $("#sms-code").value.trim();
  if (!/^\d{6}$/.test(code)) {
    $("#sms-status").textContent = "请输入 6 位验证码。";
    $("#sms-code").focus();
    return;
  }
  $("#phone").readOnly = true;
  await busy($("#sms-verify"), "#sms-status", "正在验证…", async () => {
    try {
      const { result, authenticated } = await api("sms/verify", "POST", { code, attempt: smsAttempt });
      if (authenticated) {
        smsAttempt = undefined;
        $("#sms-form").reset();
        loginDialog.close();
        await loadAccount();
      } else {
        $("#sms-status").textContent = `网易未接受验证码（${result}）。`;
      }
    } catch (error) {
      if (error.status === 410 || error.status === 502) smsAttempt = undefined;
      throw error;
    }
  });
  $("#phone").readOnly = false;
  $("#sms-code").value = "";
  $("#sms-code").disabled = !smsAttempt;
  $("#sms-verify").disabled = !smsAttempt;
});
loginDialog.addEventListener("close", () => { qrRequest += 1; });
$("#qr-start").addEventListener("click", () => busy($("#qr-start"), "#qr-status", "正在向网易获取登录码…", async () => {
  const request = ++qrRequest;
  const image = $("#qr-image");
  let imageUrl;
  try {
    const { attempt, image: encoded } = await api("qr/start", "POST");
    if (request !== qrRequest || !loginDialog.open) return;
    imageUrl = URL.createObjectURL(new Blob([Uint8Array.from(atob(encoded), char => char.charCodeAt(0))]));
    image.src = imageUrl;
    await image.decode();
    image.hidden = false;
    $("#qr-status").textContent = "等待微信扫码…";
    while (request === qrRequest && loginDialog.open) {
      await new Promise(resolve => setTimeout(resolve, 3000));
      if (request !== qrRequest || !loginDialog.open) break;
      const { state } = await api("qr/status", "POST", { attempt });
      if (state === "waiting") continue;
      if (state === "scanned") {
        $("#qr-status").textContent = "已扫码，请在微信上确认。";
        continue;
      }
      $("#qr-status").textContent = state === "confirmed" ? "网易已收到扫码确认。请使用手机验证码建立 uu-linux-hybrid 会话。" : "登录码已失效。";
      break;
    }
  } finally {
    image.hidden = true;
    image.removeAttribute("src");
    if (imageUrl) URL.revokeObjectURL(imageUrl);
  }
}));
