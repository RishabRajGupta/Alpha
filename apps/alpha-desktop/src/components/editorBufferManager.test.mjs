import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { fileURLToPath, pathToFileURL } from "node:url";

const here = path.dirname(fileURLToPath(import.meta.url));
const srcTs = path.join(here, "editorBufferManager.ts");
const tmpOut = fs.mkdtempSync(path.join(os.tmpdir(), "alpha-editor-test-"));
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

const { EditorBufferManager } = await import(
  pathToFileURL(path.join(tmpOut, "editorBufferManager.js")).href
);

test("autosave never writes one file into another on rapid file switch", () => {
  const mgr = new EditorBufferManager();
  const seqA = mgr.beginRead();
  assert.equal(mgr.completeRead(seqA, "a.rs", "fn a() {}"), true);
  mgr.setEdit("a.rs", "fn a() { /* edited */ }", "fn a() {}");

  // Switch to b.rs before a.rs flush completes
  const seqB = mgr.beginRead();
  assert.equal(mgr.completeRead(seqB, "b.rs", "fn b() {}"), true);

  // Background save for a.rs finishes
  assert.equal(mgr.markSaved("a.rs", "fn a() { /* edited */ }"), true);
  assert.equal(mgr.isDirty("a.rs"), false);
  assert.equal(mgr.getBuffer("b.rs").text, "fn b() {}");
  assert.equal(mgr.isDirty("b.rs"), false);
});

test("stale read response after switching files is ignored", () => {
  const mgr = new EditorBufferManager();
  const seqA = mgr.beginRead();
  const seqB = mgr.beginRead();

  assert.equal(mgr.completeRead(seqB, "b.rs", "file B"), true);
  // Slow read for a.rs resolves later -> must be rejected
  assert.equal(mgr.completeRead(seqA, "a.rs", "file A"), false);
  assert.equal(mgr.getBuffer("a.rs"), undefined);
  assert.equal(mgr.getBuffer("b.rs").text, "file B");
});

test("edits typed during in-flight autosave are never lost or marked clean", () => {
  const mgr = new EditorBufferManager();
  const seq = mgr.beginRead();
  mgr.completeRead(seq, "main.rs", "v0");

  mgr.setEdit("main.rs", "v1", "v0");
  // User types v2 while v1 is being written to disk
  mgr.setEdit("main.rs", "v2", "v0");

  // v1 write finishes -> buffer must remain dirty because text is v2
  assert.equal(mgr.markSaved("main.rs", "v1"), false);
  assert.equal(mgr.isDirty("main.rs"), true);
  assert.equal(mgr.getBuffer("main.rs").text, "v2");

  // Subsequent v2 flush marks it clean
  assert.equal(mgr.markSaved("main.rs", "v2"), true);
  assert.equal(mgr.isDirty("main.rs"), false);
});

test("tab close flushes only the closed dirty tab without affecting active tab", () => {
  const mgr = new EditorBufferManager();
  const writes = [];
  const s1 = mgr.beginRead();
  mgr.completeRead(s1, "a.rs", "a0");
  mgr.setEdit("a.rs", "a1", "a0");

  const s2 = mgr.beginRead();
  mgr.completeRead(s2, "b.rs", "b0");
  mgr.setEdit("b.rs", "b1", "b0");

  // Simulate closing dirty tab a.rs while b.rs remains open and dirty
  const bufA = mgr.getBuffer("a.rs");
  if (bufA && bufA.text !== bufA.savedText) {
    writes.push({ path: "a.rs", text: bufA.text });
    mgr.markSaved("a.rs", bufA.text);
  }

  assert.deepEqual(writes, [{ path: "a.rs", text: "a1" }]);
  assert.equal(mgr.isDirty("a.rs"), false);
  assert.equal(mgr.isDirty("b.rs"), true);
  assert.equal(mgr.getBuffer("b.rs").text, "b1");
});

test("vault lock flushes all dirty buffers and clears in-memory state", () => {
  const mgr = new EditorBufferManager();
  const writes = [];
  const s1 = mgr.beginRead();
  mgr.completeRead(s1, "a.rs", "a0");
  mgr.setEdit("a.rs", "a-dirty", "a0");

  const s2 = mgr.beginRead();
  mgr.completeRead(s2, "b.rs", "b0");
  // b.rs is clean

  const s3 = mgr.beginRead();
  mgr.completeRead(s3, "c.rs", "c0");
  mgr.setEdit("c.rs", "c-dirty", "c0");

  // On vault lock: flush all dirty entries, then clearAll()
  for (const item of mgr.dirtyEntries()) {
    writes.push(item);
    mgr.markSaved(item.path, item.text);
  }
  mgr.clearAll();

  assert.deepEqual(writes, [
    { path: "a.rs", text: "a-dirty" },
    { path: "c.rs", text: "c-dirty" },
  ]);
  assert.equal(mgr.getBuffer("a.rs"), undefined);
  assert.equal(mgr.getBuffer("b.rs"), undefined);
  assert.equal(mgr.getBuffer("c.rs"), undefined);
  assert.equal(mgr.isCurrentRead(s3), false);
});
