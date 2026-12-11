export const $ = selector => document.querySelector(selector);
export const formatNumber = new Intl.NumberFormat("zh-CN");

export async function api(path, method = "GET", body, signal) {
  const headers = { "x-uu-linux-hybrid": "1" };
  if (body !== undefined) headers["content-type"] = "application/json";
  const response = await fetch(`/api/${path}`, {
    method,
    headers,
    body: body === undefined ? undefined : JSON.stringify(body),
    signal,
  });
  if (!response.ok) {
    const error = new Error(await response.text() || `HTTP ${response.status}`);
    error.status = response.status;
    throw error;
  }
  return response.status === 204 || response.status === 202 ? null : response.json();
}

export function element(tag, content, className) {
  const node = document.createElement(tag);
  if (content !== undefined) node.textContent = content;
  if (className) node.className = className;
  return node;
}

export function setChecks(node, rows) {
  node.replaceChildren(...rows.map(([name, result]) => {
    const row = element("div");
    row.append(element("dt", name), element("dd", result));
    return row;
  }));
}

export function setPagination(container, page, pages) {
  container.hidden = pages <= 1;
  container.querySelector('[data-page-step="-1"]').disabled = page <= 1;
  container.querySelector('[data-page-step="1"]').disabled = page >= pages;
}

export async function busy(button, status, message, action, stillCurrent = () => true) {
  const feedback = $(status);
  button.disabled = true;
  feedback.textContent = message;
  try {
    await action();
  } catch (error) {
    if (stillCurrent()) feedback.textContent = error.message;
  } finally {
    button.disabled = false;
  }
}
