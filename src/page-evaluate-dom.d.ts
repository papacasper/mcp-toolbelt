// page.evaluate callbacks run in the browser, but tsc checks them here.
// This is only the document surface those callbacks touch, not the DOM lib.
interface PageEvaluateDocument {
  documentElement?: { scrollHeight: number };
  body: { scrollHeight: number; textContent: string | null };
}

declare const document: PageEvaluateDocument;
