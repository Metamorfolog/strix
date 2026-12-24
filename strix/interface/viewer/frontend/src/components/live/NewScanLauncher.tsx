import { useCallback, useEffect, useRef, useState } from "react";
import { Play, Square, Rocket, ChevronDown, Loader2 } from "lucide-react";
import {
  fetchModels,
  fetchScanStatus,
  startScan,
  stopScan,
  type ScanStatus,
} from "@/data/serverSource";

const SCAN_MODES = ["quick", "standard", "deep"] as const;
const STATUS_POLL_MS = 1500;

/**
 * Topbar control to launch and stop a headless scan from the browser. Picks the
 * model from the gateway's list, takes a target + optional instruction, spawns a
 * `strix` run server-side, then selects the new run once it materializes.
 */
export function NewScanLauncher({
  onLaunched,
}: {
  onLaunched: (runName: string) => void;
}) {
  const [open, setOpen] = useState(false);
  const [models, setModels] = useState<string[]>([]);
  const [model, setModel] = useState<string>("");
  const [target, setTarget] = useState("");
  const [instruction, setInstruction] = useState("");
  const [scanMode, setScanMode] = useState<(typeof SCAN_MODES)[number]>("quick");
  const [status, setStatus] = useState<ScanStatus | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const selectedOnce = useRef(false);

  // Load models once the panel first opens; keep the current scan status fresh.
  useEffect(() => {
    if (!open || models.length > 0) return;
    void fetchModels()
      .then((list) => {
        setModels(list);
        if (list.length > 0) setModel((m) => m || list[0]);
      })
      .catch(() => setError("Could not load models"));
  }, [open, models.length]);

  // Poll scan status so a running scan shows Stop, and a newly-created run gets
  // auto-selected in the viewer.
  useEffect(() => {
    let cancelled = false;
    let timer: ReturnType<typeof setTimeout> | undefined;
    const tick = async () => {
      try {
        const s = await fetchScanStatus();
        if (cancelled) return;
        setStatus(s);
        if (s.run_name && !selectedOnce.current) {
          selectedOnce.current = true;
          onLaunched(s.run_name);
        }
        if (!s.running && !s.run_name) selectedOnce.current = false;
      } catch {
        /* status is best-effort */
      }
      if (!cancelled) timer = setTimeout(tick, STATUS_POLL_MS);
    };
    void tick();
    return () => {
      cancelled = true;
      if (timer) clearTimeout(timer);
    };
  }, [onLaunched]);

  const launch = useCallback(async () => {
    setError(null);
    if (!target.trim()) {
      setError("Enter a target");
      return;
    }
    if (!model) {
      setError("Pick a model");
      return;
    }
    setBusy(true);
    selectedOnce.current = false;
    const res = await startScan({
      target: target.trim(),
      model,
      instruction: instruction.trim() || undefined,
      scan_mode: scanMode,
    });
    setBusy(false);
    if (!res.ok) {
      setError(res.error);
      return;
    }
    setStatus(res.status);
    setOpen(false);
    setTarget("");
    setInstruction("");
  }, [target, model, instruction, scanMode]);

  const halt = useCallback(async () => {
    setBusy(true);
    const s = await stopScan();
    setBusy(false);
    setStatus(s);
  }, []);

  const running = status?.running === true;

  return (
    <div className="relative">
      {running ? (
        <button
          onClick={() => void halt()}
          disabled={busy}
          className="flex items-center gap-2 rounded-lg border border-red-500/40 bg-red-500/10 px-3 py-2 text-sm font-semibold text-red-300 transition-colors hover:bg-red-500/20 disabled:opacity-50"
          title={status?.target ? `Stop scan of ${status.target}` : "Stop scan"}
        >
          {busy ? <Loader2 className="h-4 w-4 animate-spin" /> : <Square className="h-4 w-4" />}
          Stop scan
        </button>
      ) : (
        <button
          onClick={() => setOpen((o) => !o)}
          className="flex items-center gap-2 rounded-lg bg-white px-3 py-2 text-sm font-semibold text-black transition-opacity hover:opacity-90"
        >
          <Rocket className="h-4 w-4" />
          New scan
          <ChevronDown className="h-4 w-4 text-[#555]" aria-hidden="true" />
        </button>
      )}

      {open && !running && (
        <>
          {/* Dim backdrop; tap to dismiss (mobile bottom-sheet affordance). */}
          <div
            className="fixed inset-0 z-40 bg-black/60 sm:hidden"
            onClick={() => setOpen(false)}
            aria-hidden="true"
          />
          <div
            className="fixed inset-x-0 bottom-0 z-50 max-h-[85vh] overflow-y-auto rounded-t-2xl p-4 pb-[calc(1rem+env(safe-area-inset-bottom))] shadow-2xl sm:absolute sm:inset-x-auto sm:bottom-auto sm:right-0 sm:mt-2 sm:max-h-none sm:w-96 sm:rounded-xl sm:pb-4"
            style={{ border: "1px solid #3a3a3a", background: "#0a0a0a" }}
          >
            <div className="mx-auto mb-3 h-1 w-10 rounded-full bg-[#333] sm:hidden" aria-hidden="true" />
          <p className="mb-3 text-[11px] font-semibold uppercase tracking-wide text-[#666]">
            Launch a new pentest
          </p>

          <label className="block text-xs font-medium text-[#aaa]">Target</label>
          <input
            value={target}
            onChange={(e) => setTarget(e.target.value)}
            placeholder="https://example.com or ./repo"
            className="mt-1 w-full rounded-lg border border-[#2a2a2a] bg-black px-3 py-2 text-sm text-white outline-none focus:border-[#555]"
          />

          <div className="mt-3 flex gap-2">
            <div className="flex-1">
              <label className="block text-xs font-medium text-[#aaa]">Model</label>
              <select
                value={model}
                onChange={(e) => setModel(e.target.value)}
                className="mt-1 w-full rounded-lg border border-[#2a2a2a] bg-black px-3 py-2 text-sm text-white outline-none focus:border-[#555]"
              >
                {models.length === 0 && <option value="">loading…</option>}
                {models.map((m) => (
                  <option key={m} value={m}>
                    {m}
                  </option>
                ))}
              </select>
            </div>
            <div className="w-28">
              <label className="block text-xs font-medium text-[#aaa]">Depth</label>
              <select
                value={scanMode}
                onChange={(e) => setScanMode(e.target.value as (typeof SCAN_MODES)[number])}
                className="mt-1 w-full rounded-lg border border-[#2a2a2a] bg-black px-3 py-2 text-sm text-white outline-none focus:border-[#555]"
              >
                {SCAN_MODES.map((m) => (
                  <option key={m} value={m}>
                    {m}
                  </option>
                ))}
              </select>
            </div>
          </div>

          <label className="mt-3 block text-xs font-medium text-[#aaa]">
            Instruction <span className="text-[#555]">(optional)</span>
          </label>
          <textarea
            value={instruction}
            onChange={(e) => setInstruction(e.target.value)}
            rows={2}
            placeholder="Focus on authentication…"
            className="mt-1 w-full resize-none rounded-lg border border-[#2a2a2a] bg-black px-3 py-2 text-sm text-white outline-none focus:border-[#555]"
          />

          {error && <p className="mt-2 text-xs text-red-400">{error}</p>}

          <div className="mt-4 flex justify-end gap-2">
            <button
              onClick={() => setOpen(false)}
              className="rounded-lg px-3 py-2 text-sm text-[#888] transition-colors hover:text-white"
            >
              Cancel
            </button>
            <button
              onClick={() => void launch()}
              disabled={busy}
              className="flex items-center gap-1.5 rounded-lg bg-emerald-500 px-3 py-2 text-sm font-semibold text-black transition-opacity hover:opacity-90 disabled:opacity-50"
            >
              {busy ? <Loader2 className="h-4 w-4 animate-spin" /> : <Play className="h-4 w-4" />}
              Start scan
            </button>
          </div>
          </div>
        </>
      )}
    </div>
  );
}
