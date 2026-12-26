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
