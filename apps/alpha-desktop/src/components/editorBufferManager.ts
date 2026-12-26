export interface FileBuffer {
  text: string;
  savedText: string;
}

export class EditorBufferManager {
  private buffers: Record<string, FileBuffer> = {};
  private readSeq = 0;

  getBuffer(path: string): FileBuffer | undefined {
    return this.buffers[path];
  }

  isDirty(path: string): boolean {
    const buf = this.buffers[path];
    return buf !== undefined && buf.text !== buf.savedText;
  }

  setEdit(path: string, text: string, savedText: string): void {
    this.buffers[path] = { text, savedText };
  }

  beginRead(): number {
    this.readSeq += 1;
    return this.readSeq;
  }

  completeRead(seq: number, path: string, content: string): boolean {
    if (this.readSeq !== seq) {
      return false;
    }
    this.buffers[path] = { text: content, savedText: content };
    return true;
  }

  isCurrentRead(seq: number): boolean {
    return this.readSeq === seq;
  }

  markSaved(path: string, writtenContent: string): boolean {
    const buf = this.buffers[path];
    if (!buf) return false;
    buf.savedText = writtenContent;
    // Only report clean if no newer edit happened while the write was in flight.
    return buf.text === writtenContent;
  }

  /** Returns all currently dirty `(path, text)` pairs for flushing on tab close or vault lock. */
  dirtyEntries(): Array<{ path: string; text: string }> {
    const out: Array<{ path: string; text: string }> = [];
    for (const [path, buf] of Object.entries(this.buffers)) {
      if (buf.text !== buf.savedText) {
        out.push({ path, text: buf.text });
      }
    }
    return out;
  }

  /** Clears all in-memory buffers on vault lock so no secrets/plaintext remain in memory. */
  clearAll(): void {
    this.buffers = {};
    this.readSeq += 1;
  }
}
