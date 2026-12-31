import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { fileURLToPath, pathToFileURL } from "node:url";

const here = path.dirname(fileURLToPath(import.meta.url));
const srcTs = path.join(here, "commandRegistry.ts");
const tmpOut = fs.mkdtempSync(path.join(os.tmpdir(), "alpha-cmd-test-"));
const tscBin = path.resolve(here, "../../node_modules/.bin/tsc");

execFileSync(tscBin, [
  "--ignoreConfig",
  srcTs,
  "--outDir",
  tmpOut,
  "--module",
  "esnext",
  "--target",
  "es2022",
]);

const {
  COMMAND_DEFS,
  normalizeCombo,
  isMacReservedCombo,
  findKeybindingConflicts,
  formatComboDisplay,
  getEffectiveKey,
} = await import(pathToFileURL(path.join(tmpOut, "commandRegistry.js")).href);

test.after(() => {
  fs.rmSync(tmpOut, { recursive: true, force: true });
});

test("every COMMAND_DEFS entry has valid id, title, category, and when", () => {
  const validCategories = new Set([
    "General",
    "Navigation",
    "Tabs",
    "Explorer",
    "Editor",
    "Version Control",
    "Vault",
  ]);
  const validWhen = new Set(["always", "unlocked", "editor", "explorer", "noTextFocus"]);
  const seenIds = new Set();

  assert.ok(COMMAND_DEFS.length >= 40, "expected full command registry");

  for (const def of COMMAND_DEFS) {
    assert.ok(typeof def.id === "string" && def.id.trim().length > 0, `empty id`);
    assert.ok(!seenIds.has(def.id), `duplicate command id: ${def.id}`);
    seenIds.add(def.id);

    assert.ok(typeof def.title === "string" && def.title.trim().length > 0, `empty title for ${def.id}`);
    assert.ok(validCategories.has(def.category), `invalid category for ${def.id}: ${def.category}`);
    assert.ok(validWhen.has(def.when), `invalid when for ${def.id}: ${def.when}`);
  }
});

test("no unintended duplicate default shortcuts or macOS reserved defaults", () => {
  const byCombo = new Map();
  for (const def of COMMAND_DEFS) {
    for (const raw of [def.defaultKey, def.altKey].filter(Boolean)) {
      const norm = normalizeCombo(raw);
      assert.ok(norm.length > 0, `invalid combo "${raw}" on ${def.id}`);
      assert.equal(isMacReservedCombo(norm), false, `default combo ${norm} on ${def.id} is macOS reserved`);
      const list = byCombo.get(norm) ?? [];
      list.push(def.id);
      byCombo.set(norm, list);
    }
  }

  for (const [combo, ids] of byCombo.entries()) {
    assert.equal(ids.length, 1, `duplicate default shortcut ${combo}: ${ids.join(", ")}`);
  }
});

test("normalizeCombo, isMacReservedCombo, formatComboDisplay, and findKeybindingConflicts work", () => {
  assert.equal(normalizeCombo("cmd+shift+p"), "Shift+Mod+P");
  assert.equal(normalizeCombo("ctrl+alt+enter"), "Ctrl+Alt+Enter");
  assert.equal(normalizeCombo("   "), "");

  assert.equal(isMacReservedCombo("Mod+Q"), true);
  assert.equal(isMacReservedCombo("cmd+h"), true);
  assert.equal(isMacReservedCombo("Mod+W"), false);

  assert.equal(formatComboDisplay("Mod+Shift+P"), "⇧⌘P");
  assert.equal(formatComboDisplay("Mod+Enter"), "⌘↩");

  const conflicts = findKeybindingConflicts("vcs.push", "cmd+w", {});
  assert.deepEqual(
    conflicts.map((c) => c.id),
    ["workbench.action.closeActiveTab"]
  );

  const overridden = findKeybindingConflicts("vcs.push", "cmd+w", {
    "workbench.action.closeActiveTab": "Mod+Shift+W",
  });
  assert.equal(overridden.length, 0);

  assert.equal(
    getEffectiveKey(
      COMMAND_DEFS.find((d) => d.id === "workbench.action.closeActiveTab"),
      { "workbench.action.closeActiveTab": "" }
    ),
    ""
  );
});
