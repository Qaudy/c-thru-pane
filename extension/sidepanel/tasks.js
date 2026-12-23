// "Show an agent once": record a task, check its steps, save it, and run it later.
import { createSvgIcon } from "./dom.js";

const $ = (id) => document.getElementById(id);

const el = (tag, className, text) => {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text) node.textContent = text;
  return node;
};

function host(url) {
  try {
    return new URL(url).host;
  } catch {
    return url;
  }
}

const quoted = (text) => `“${text || "no name"}”`;

/** A step in plain words: [text, detail, tone]. */
export function describeStep(step, { live = false } = {}) {
  const name = quoted(step.label);
  switch (step.do) {
    case "open": return [`Open ${host(step.value)}`];
    case "click": return [`Click ${name}`];
    case "press": return [`Press Enter in ${name}`];
    case "check": return [`Tick ${name}`];
    case "uncheck": return [`Untick ${name}`];
    case "upload": return [`Pick a file for ${name}`, "You do this part yourself.", "lock"];
    case "secret": return [`Type your ${step.value}`, "Not recorded. You do this part yourself.", "lock"];
    case "type":
      if (live) return [`Type in ${name}`, "What you typed is hidden."];
      return [`Type in ${name}`, step.ask ? "Asks you each time." : `Always types ${quoted(step.value)}.`, step.ask ? "ask" : ""];
    case "choose":
      if (live || !step.ask) return [`Choose ${quoted(step.value)} in ${name}`];
      return [`Choose ${name}`, `Asks you each time. You chose ${quoted(step.value)}.`, "ask"];
    default: return [step.do];
  }
}

/**
 * `panel` is what this needs from the rest of the panel: getState, send, showError, switchView, getView,
 * agents (those that can chat), getAgent, selectAgent, model and confirmOnSecondClick.
 */
export function initTasks(panel) {
  let mode = ""; // "record" | "review" | "run"
  let draft = null; // { id?, name, steps } while reviewing
  let running = null; // the saved task on the run screen
  let runAnswers = [];
  let lastStatus = "";

  const tasks = () => (panel.getState()?.automations || []).filter((item) => item.kind === "task");
  const recording = () => panel.getState()?.recording || null;

  async function send(message, fallback) {
    const res = await panel.send(message).catch((error) => ({ error: error.message }));
    if (res?.ok) return res;
    $("taskError").textContent = res?.error || fallback;
    return null;
  }

  function stepRow(step, index, live) {
    const row = el("li", "task-step");
    const body = el("div", "task-step-text");
    const [text, detail, tone] = describeStep(step, { live });
    const main = el("span", "", text);
    if (step.do === "open") main.title = step.value;
    body.append(main);
    if (detail) body.append(el("small", tone, detail));
    row.append(body);
    if (live) return row;
    if (["type", "choose"].includes(step.do) && step.value) {
      const toggle = el("button", "text-action-btn", step.ask ? (step.do === "type" ? "Keep what I typed" : "Always use this") : "Ask each time");
      toggle.type = "button";
      toggle.addEventListener("click", () => {
        step.ask = !step.ask;
        renderReview();
        $("taskSteps").children[index].querySelector(".text-action-btn").focus();
      });
      body.append(toggle);
    }
    const remove = el("button", "icon-btn icon-btn-sm");
    remove.type = "button";
    remove.title = "Remove step";
    remove.setAttribute("aria-label", `Remove step ${index + 1}: ${text}`);
    remove.append(createSvgIcon("x", 13));
    remove.addEventListener("click", () => {
      draft.steps.splice(index, 1);
      renderReview();
      ($("taskSteps").children[Math.min(index, draft.steps.length - 1)]?.querySelector(".icon-btn") || $("taskName")).focus();
    });
    row.append(remove);
    return row;
  }

  function show(next, { title = "", hint = "", primary, secondary }) {
    mode = next;
    $("view-task").dataset.mode = next;
    $("taskTitle").textContent = title;
    $("taskHint").textContent = hint;
    $("taskPrimaryBtn").textContent = primary;
    $("taskSecondaryBtn").textContent = secondary;
    $("taskError").textContent = "";
  }

  function renderRecording() {
    const { steps, notice } = recording();
    $("taskHint").textContent = notice || "Do the task on the page as you normally would.";
    const list = $("taskSteps");
    const atEnd = list.scrollHeight - list.scrollTop - list.clientHeight < 40;
    list.replaceChildren(...steps.map((step, i) => stepRow(step, i, true)));
    if (atEnd) list.scrollTop = list.scrollHeight;
  }

  function renderReview() {
    $("taskSteps").replaceChildren(...draft.steps.map((step, i) => stepRow(step, i, false)));
    $("taskPrimaryBtn").disabled = draft.steps.length === 0;
  }

  function openRecording() {
    show("record", { title: `Show ${panel.getAgent().name} how`, primary: "Done", secondary: "Cancel" });
    $("taskPrimaryBtn").disabled = false;
    renderRecording();
    panel.switchView("task");
  }

  function openReview(source, notice = "") {
    draft = structuredClone({ id: source.id, name: source.name || "", steps: source.steps });
    show("review", { title: draft.id ? "Edit steps" : "Check the steps", hint: notice, primary: "Save task", secondary: draft.id ? "Cancel" : "Discard" });
    $("taskName").value = draft.name;
    renderReview();
    panel.switchView("task");
    $("taskName").focus();
  }

  function openRun(task) {
    running = task;
    const steps = `${task.steps.length} ${task.steps.length === 1 ? "step" : "steps"}`;
    show("run", { title: task.name, hint: task.url ? `${steps} on ${host(task.url)}` : steps, primary: "Run", secondary: "Edit steps" });
    runAnswers = [];
    $("taskValues").replaceChildren(...task.steps.flatMap((step, index) => {
      if (!step.ask) return [];
      const label = el("label", "", step.label || `Step ${index + 1}`);
      const input = el("input");
      input.type = "text";
      input.maxLength = 2000;
      input.autocomplete = "off";
      input.value = step.value || "";
      label.append(input);
      runAnswers.push({ index, input, name: step.label || `step ${index + 1}` });
      return [label];
    }));
    const options = panel.agents().map((agent) => {
      const option = el("option", "", agent.name);
      option.value = agent.id;
      return option;
    });
    $("taskAgent").replaceChildren(...options);
    $("taskAgent").value = panel.getAgent().id;
    if (!$("taskAgent").value && options.length) $("taskAgent").value = options[0].value;
    $("taskPrimaryBtn").disabled = options.length === 0;
    panel.switchView("task");
    (runAnswers[0]?.input || $("taskPrimaryBtn")).focus();
  }

  function close(view = "chat") {
    mode = "";
    draft = null;
    running = null;
    if (panel.getView() === "task") panel.switchView(view, "activity");
  }

  const discardRecording = () => panel.send({ type: "ui:record", op: "discard" }).catch(() => {});

  const primary = {
    record: () => send({ type: "ui:record", op: "done" }, "Could not stop recording."),
    async review() {
      const { id, steps } = draft;
      const item = { kind: "task", ...(id ? { id } : {}), name: $("taskName").value, steps };
      if (!await send({ type: "ui:automation", op: id ? "update" : "create", item }, "Could not save the task.")) return;
      close("drawer");
      if (!id) await discardRecording(); // it's on the Hub now
    },
    async run() {
      const missing = runAnswers.find(({ input }) => !input.value.trim());
      if (missing) {
        $("taskError").textContent = `Fill in ${missing.name}.`;
        missing.input.focus();
        return;
      }
      const agentId = $("taskAgent").value;
      const values = Object.fromEntries(runAnswers.map(({ index, input }) => [index, input.value.trim()]));
      $("taskPrimaryBtn").textContent = "Starting…";
      const started = await send({ type: "ui:run_task", id: running.id, agentId, values, model: panel.model(agentId) }, "Could not start the task.");
      $("taskPrimaryBtn").textContent = "Run";
      if (!started) return;
      close();
      panel.selectAgent(agentId);
    },
  };

  async function onPrimary() {
    $("taskError").textContent = "";
    $("taskPrimaryBtn").disabled = true;
    try {
      await primary[mode]?.();
    } finally {
      $("taskPrimaryBtn").disabled = mode === "review" && draft.steps.length === 0;
    }
  }

  async function onSecondary() {
    if (mode === "run") {
      openReview(running);
    } else if (draft?.id) {
      openRun(tasks().find((task) => task.id === draft.id) || draft);
    } else {
      await discardRecording();
      close();
    }
  }

  $("taskForm").addEventListener("input", () => { $("taskError").textContent = ""; });
  $("taskForm").addEventListener("submit", (event) => {
    event.preventDefault();
    if (!$("taskPrimaryBtn").disabled) onPrimary();
  });
  $("taskSecondaryBtn").addEventListener("click", onSecondary);
  panel.confirmOnSecondClick($("taskDeleteBtn"), "Delete for good?", async () => {
    if (await send({ type: "ui:automation", op: "delete", item: { id: running.id } }, "Could not delete the task.")) close("drawer");
  });
  const resume = () => {
    const current = recording();
    if (current?.status === "recording") openRecording();
    else if (current) {
      if (mode === "review" && draft && !draft.id) panel.switchView("task"); // keep the edits so far
      else openReview(current, current.notice);
    }
  };
  $("recordBarBtn").addEventListener("click", resume);

  return {
    async start() {
      if (recording()) return resume();
      const res = await panel.send({ type: "ui:record", op: "start" }).catch((error) => ({ error: error.message }));
      if (!res?.ok) return panel.showError(res?.error || "Could not start recording.");
      panel.showError("");
      panel.getState().recording = res.recording;
      openRecording();
    },

    /** Called whenever the worker's state changes. */
    render() {
      const current = recording();
      const items = tasks();
      $("recordBar").classList.toggle("hidden", !current);
      $("recordText").textContent = current?.status === "recording"
        ? `Recording one tab · ${current.steps.length} ${current.steps.length === 1 ? "step" : "steps"}`
        : "Your recorded steps aren't saved yet";
      $("recordBarBtn").textContent = current?.status === "recording" ? "Show" : "Check them";
      $("recordBar").querySelector(".record-dot").classList.toggle("hidden", current?.status !== "recording");

      const status = current?.status || "";
      if (mode === "record" && status === "recording") renderRecording();
      else if (mode === "record" && status === "review") {
        if (panel.getView() === "task") openReview(current, current.notice);
        else mode = "";
      } else if (!status && lastStatus && (mode === "record" || (mode === "review" && !draft.id))) {
        close(); // cancelled in another window
      }
      lastStatus = status;

      $("tasksSection").classList.toggle("hidden", items.length === 0);
      $("tasksList").replaceChildren(...items.map((task) => {
        const row = el("button", "task-row");
        row.type = "button";
        row.append(el("span", "task-row-name", task.name), el("span", "task-row-meta", task.url ? host(task.url) : `${task.steps.length} steps`));
        const last = task.history?.at(-1);
        if (last) row.append(el("span", "task-row-last", `Last run ${last.at.replace("T", " ")}: ${last.text}`));
        row.addEventListener("click", () => openRun(task));
        return row;
      }));
    },
  };
}
