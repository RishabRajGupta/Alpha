import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { fileURLToPath, pathToFileURL } from "node:url";

const here = path.dirname(fileURLToPath(import.meta.url));
const srcTs = path.join(here, "useSettings.ts");
const tmpOut = fs.mkdtempSync(path.join(os.tmpdir(), "alpha-settings-test-"));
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
  DEFAULT_SETTINGS,
  SECTION_SETTING_KEYS,
  resetSettingsSection,
  loadSettings,
  saveSettings,
  applySettingsToDocument,
} = await import(pathToFileURL(path.join(tmpOut, "useSettings.js")).href);

test.after(() => {
  fs.rmSync(tmpOut, { recursive: true, force: true });
});

test("SECTION_SETTING_KEYS covers every AlphaSettings field", () => {
  const allSectionKeys = new Set(Object.values(SECTION_SETTING_KEYS).flat());
  for (const key of Object.keys(DEFAULT_SETTINGS)) {
    assert.ok(allSectionKeys.has(key), `missing ${key} from SECTION_SETTING_KEYS`);
  }
});

test("resetSettingsSection resets only the target section", () => {
  const modified = {
    ...DEFAULT_SETTINGS,
    accent: "emerald",
    uiFontWeight: 500,
    tabWidth: 4,
    autoLockMinutes: 15,
  };
  const resetApp = resetSettingsSection(modified, "appearance");
  assert.equal(resetApp.accent, DEFAULT_SETTINGS.accent);
  assert.equal(resetApp.uiFontWeight, DEFAULT_SETTINGS.uiFontWeight);
  assert.equal(resetApp.tabWidth, 4);
  assert.equal(resetApp.autoLockMinutes, 15);
});

test("saveSettings and loadSettings roundtrip via localStorage", () => {
  const store = new Map();
  globalThis.localStorage = {
    getItem: (k) => (store.has(k) ? store.get(k) : null),
    setItem: (k, v) => store.set(k, String(v)),
  };

  const next = { ...DEFAULT_SETTINGS, editorLineHeight: 1.65, ignorePatterns: "*.log, dist" };
  saveSettings(next);
  const loaded = loadSettings();
  assert.equal(loaded.editorLineHeight, 1.65);
  assert.equal(loaded.ignorePatterns, "*.log, dist");
});

test("applySettingsToDocument sets CSS vars and classes", () => {
  const props = new Map();
  const classes = new Set();
  const attrs = new Map();
  globalThis.document = {
    documentElement: {
      setAttribute: (k, v) => attrs.set(k, v),
      style: {
        fontSize: "",
        colorScheme: "",
        setProperty: (k, v) => props.set(k, v),
      },
      classList: {
        toggle: (cls, force) => {
          if (force) classes.add(cls);
          else classes.delete(cls);
        },
      },
    },
  };

  applySettingsToDocument({
    ...DEFAULT_SETTINGS,
    theme: "light",
    accent: "violet",
    uiTextSize: 15,
    uiFontWeight: 500,
    density: "compact",
    reduceMotion: true,
  });

  assert.equal(attrs.get("data-theme"), "light");
  assert.equal(props.get("--accent"), "#8b5cf6");
  assert.equal(props.get("--font-weight-ui"), "500");
  assert.equal(globalThis.document.documentElement.style.fontSize, "15px");
  assert.equal(classes.has("density-compact"), true);
  assert.equal(classes.has("reduce-motion-force"), true);
});
